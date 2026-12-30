"""The read-only ``status`` report (ADR-0016 decision 12, Phase 5 plan 4.12).

Pure over what the caller injects, like ``clients.flow``: the ``FlowContext`` (adapters,
environment mapping, project, data root, policy path, clock), the policy and event callbacks
``cli`` passes in (``clients`` never imports ``policy`` or ``telemetry``), the event
directories ``clients.ui`` computed from its environment, and the ``Prompter`` it writes to.

What it shows, in order:

1. Per known file (every file the protected-state file names, and every file the clients read
   for the current project): each protected entry as ``ok``, ``drift: unwrapped``,
   ``drift: changed`` (still wrapped, but no longer the entry protect wrote) or
   ``file missing``; ``wrapped-unmanaged`` entries; unprotected stdio entries; and remote,
   plugin, system and managed entries as not covered.
2. The default policy path, whether it is valid, and its approval mode, with a warning when
   ``XDG_CONFIG_HOME`` is set on POSIX: it moves the default path that project entries rely on
   (Phase 5 plan 4.4).
3. Blocks per server over the last 7 days with the most common reason codes, per event
   directory (owner decision D2 in ADR-0016 may name two).

Nothing is created or written: no lock, state, backup or policy. Every value from a file or an
event is escaped; entries are shown by name only, never with their command, arguments or
environment. Exit 0 when the report could be made, 1 when the protected-state file cannot be
used.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol

from mcp_security_proxy.clients._jsonconfig import is_wrapped, project_wrap_problems
from mcp_security_proxy.clients.display import escape, escape_line, lookalike_lines
from mcp_security_proxy.clients.edit import current_entry_digest, entry_body, is_already_wrapped
from mcp_security_proxy.clients.flow import (
    EXIT_FAILED,
    EXIT_OK,
    PROJECT_OPTIONS_LABEL,
    FlowContext,
    locate_record,
    read_client,
)
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ClientId,
    ConfigDocument,
    ConfigLocation,
    EntryReason,
    EntryState,
    Prompter,
    ProtectedRecord,
    ProtectedState,
    Scope,
    ServerEntry,
    Transport,
)
from mcp_security_proxy.clients.state import StateError, find_record, load_state

__all__ = [
    "WINDOW_DAYS",
    "BlockCounts",
    "EventCounts",
    "EventDirectory",
    "PolicyStatus",
    "StatusHooks",
    "status",
]

WINDOW_DAYS = 7
_MISSING = "file missing"

# Event kinds as the report names them (``core.EventType`` values).
_KIND_LABELS = {
    "tools_checked": "hidden tools",
    "call_checked": "blocked calls",
    "result_checked": "withheld results",
}


@dataclass(frozen=True)
class PolicyStatus:
    """What ``status`` shows about a valid policy."""

    # The startup approval mode, or ``None`` without an ``[approval]`` section.
    approval_mode: str | None


class BlockCounts(Protocol):
    """Blocks for one server ID, as the event reader returns them (``telemetry.reader``)."""

    @property
    def server_id(self) -> str: ...
    @property
    def blocks(self) -> int: ...
    @property
    def kinds(self) -> Sequence[tuple[str, int]]: ...
    @property
    def reasons(self) -> Sequence[tuple[str, int]]: ...


class EventCounts(Protocol):
    """One events directory's summary, as the event reader returns it."""

    @property
    def exists(self) -> bool: ...
    @property
    def servers(self) -> Sequence[BlockCounts]: ...
    @property
    def files_read(self) -> int: ...
    @property
    def files_unreadable(self) -> int: ...
    @property
    def lines_skipped(self) -> int: ...
    @property
    def truncated(self) -> bool: ...


@dataclass(frozen=True)
class StatusHooks:
    """Callbacks passed in by ``cli``.

    ``check_policy`` raises ``ValueError`` (or ``OSError``) with a message that names no policy
    content when the policy is invalid. ``summarise_events`` reads one events directory, bounded
    and read-only, over the ``WINDOW_DAYS`` days before the given time.
    """

    check_policy: Callable[[Path], PolicyStatus]
    summarise_events: Callable[[Path, datetime], EventCounts]


@dataclass(frozen=True)
class EventDirectory:
    """An events directory and a fixed note on where it comes from (empty for the only one)."""

    path: Path
    source: str = ""


@dataclass
class _File:
    """A known file: its location, the parsed document or why there is none, and the state
    records whose entries its document does not list."""

    client: ClientId
    scope: Scope
    path: Path
    location: ConfigLocation | None = None
    document: ConfigDocument | None = None
    problem: str | None = None
    records: list[ProtectedRecord] = field(default_factory=list)


def _say(out: Prompter, text: str = "") -> None:
    out.write(text + "\n")


def _path(path: Path) -> str:
    return escape(str(path))


# --- reading ---------------------------------------------------------------------------------


def _read(ctx: FlowContext, location: ConfigLocation) -> _File:
    file = _File(location.client, location.scope, location.path, location)
    try:
        file.document = ctx.adapter(location.client).read(location)
    except FileNotFoundError:
        file.problem = _MISSING
    except OSError as exc:
        file.problem = f"cannot read: {type(exc).__name__}"
    return file


def _project_files(ctx: FlowContext) -> list[_File]:
    """Every file the clients read for the current project that exists, resolved per client."""
    files: list[_File] = []
    for adapter in ctx.adapters:
        documents, unreadable = read_client(adapter, adapter.locations(ctx.env, ctx.project))
        for document in adapter.resolve(documents):
            loc = document.location
            files.append(_File(loc.client, loc.scope, loc.path, loc, document))
        files += [
            _File(loc.client, loc.scope, loc.path, loc, problem=f"cannot read: {error}")
            for loc, error in unreadable
        ]
    return files


def _block_for(ctx: FlowContext, files: list[_File], record: ProtectedRecord) -> _File:
    # The same lookup as ``restore``, so both agree on which file a record belongs to.
    location = locate_record(ctx, record, writable_only=False)
    if location is not None:
        for file in files:
            if file.location == location:
                return file
        file = _read(ctx, location)
    else:
        key = (record.client, record.scope, record.path)
        for file in files:
            if file.location is None and (file.client, file.scope, file.path) == key:
                return file
        file = _File(*key, problem="not checked: the client no longer lists this file")
    files.append(file)
    return file


def _attach_records(ctx: FlowContext, files: list[_File], state: ProtectedState) -> None:
    """Give every record whose entry no listed document shows to the block of its file.

    Such a record belongs to another project, or its entry or file is gone. Its file is found
    through its adapter and read once; it is not resolved against the client's other files,
    because the current project's scopes do not shadow another project's entries.
    """
    listed = {
        (entry.path, entry.locator)
        for file in files
        if file.document is not None
        for entry in file.document.entries
    }
    for record in state.records:
        if (record.path, record.locator) not in listed:
            _block_for(ctx, files, record).records.append(record)


# --- per file ----------------------------------------------------------------------------------


def _record_state(file: _File, record: ProtectedRecord) -> str:
    document = file.document
    if document is None:
        return file.problem or _MISSING
    if document.problem is EntryReason.UNPARSEABLE:
        return "unknown: the file does not parse"
    body = entry_body(document, record.locator)
    if body is None:
        return "drift: unwrapped (the entry is gone)"
    command, raw_args = body.get("command"), body.get("args", [])
    args = [arg for arg in raw_args if isinstance(arg, str)] if isinstance(raw_args, list) else []
    if not (
        isinstance(command, str)
        and isinstance(raw_args, list)
        and len(args) == len(raw_args)
        and is_wrapped(command, args)
    ):
        return "drift: unwrapped"
    if document.location.scope is Scope.PROJECT and project_wrap_problems(command, args):
        # Not what protect writes in a project file (ADR-0016 decision 3), whatever the digest.
        return "drift: changed"
    if current_entry_digest(document, record.locator) != record.wrapped_digest:
        return "drift: changed"
    return "ok"


def _not_covered(entry: ServerEntry) -> str:
    if entry.reason is EntryReason.PROJECT_PROXY_OPTIONS:
        return f"not covered ({PROJECT_OPTIONS_LABEL})"
    if entry.reason is EntryReason.READ_ONLY_SCOPE:
        text = f"not covered ({entry.scope.value} scope, read-only)"
    elif entry.reason is not None:
        text = f"not covered ({entry.reason.value})"
    else:
        text = "not covered"
    if entry.transport is Transport.STDIO and is_already_wrapped(entry):
        text += ", starts the proxy"
    return text


def _entry_line(entry: ServerEntry, state: ProtectedState, file: _File) -> str:
    record = find_record(state, entry.path, entry.locator)
    if record is not None and entry.reason is EntryReason.PROJECT_PROXY_OPTIONS:
        server_id = escape(record.server_id)
        text = f"{_not_covered(entry)}; record {server_id}: {_record_state(file, record)}"
    elif record is not None:
        text = f"protected as {escape(record.server_id)}: {_record_state(file, record)}"
    elif entry.state is EntryState.WRAPPED_UNMANAGED:
        text = "wrapped-unmanaged (starts the proxy; protect has no record of it)"
    elif entry.state is EntryState.UNPROTECTED:
        text = "unprotected (stdio)"
    elif entry.state is EntryState.NOT_SUPPORTED:
        text = _not_covered(entry)
    else:
        text = entry.state.value
    if not entry.effective:
        text += ", shadowed: the client does not use this entry"
    return f"  {escape(entry.name)}  {text}"


def _file_block(file: _File, state: ProtectedState) -> list[str]:
    header = f"{file.client.value}  {file.scope.value}  {_path(file.path)}"
    if file.location is not None and file.location.project_root is not None:
        header += f"  for project {_path(file.location.project_root)}"
    if file.document is None:
        header += f"  ({escape_line(file.problem or _MISSING)})"
    elif file.document.problem is not None:
        header += f"  [{file.document.problem.value}]"
    lines = [header]
    if file.document is not None:
        lines += [_entry_line(entry, state, file) for entry in file.document.entries]
    for record in file.records:
        server_id = escape(record.server_id)
        lines.append(
            f"  {escape(record.name)}  protected as {server_id}: {_record_state(file, record)}"
        )
    if len(lines) == 1:
        lines.append("  (no servers)")
    return lines


def _files_section(ctx: FlowContext, out: Prompter, state: ProtectedState) -> None:
    files = _project_files(ctx)
    _attach_records(ctx, files, state)
    clients, scopes = list(ClientId), list(Scope)
    files.sort(key=lambda f: (clients.index(f.client), scopes.index(f.scope), str(f.path)))
    _say(out, "Configuration files:")
    if not files:
        _say(out, "  (none found and none protected)")
    for file in files:
        for line in _file_block(file, state):
            _say(out, line)
    names = (e.name for f in files if f.document is not None for e in f.document.entries)
    for line in lookalike_lines(names):
        _say(out, line)


# --- policy ------------------------------------------------------------------------------------


def _policy_section(ctx: FlowContext, hooks: StatusHooks, out: Prompter) -> None:
    path = _path(ctx.policy_path)
    if not ctx.policy_path.exists():
        _say(out, f"Policy: {path}  missing")
    else:
        try:
            policy = hooks.check_policy(ctx.policy_path)
        except (ValueError, OSError) as exc:
            _say(out, f"Policy: {path}  not valid: {escape_line(str(exc))}")
        else:
            mode = (
                escape_line(policy.approval_mode)
                if policy.approval_mode is not None
                else "none (no [approval] section: every escalation blocks)"
            )
            _say(out, f"Policy: {path}  valid; approval mode: {mode}")
    if ctx.os_family is not OsFamily.WINDOWS and ctx.env.get("XDG_CONFIG_HOME"):
        _say(out, "Warning: XDG_CONFIG_HOME is set. It moves the default policy path, which")
        _say(out, "project entries rely on (they pass no --policy). A client that does not")
        _say(out, "forward it, such as Codex, starts the proxy with a different policy path.")


# --- events ------------------------------------------------------------------------------------


def _counts(pairs: Sequence[tuple[str, int]], labels: dict[str, str] | None = None) -> str:
    shown = ((labels or {}).get(key, escape_line(key)) for key, _count in pairs)
    return ", ".join(f"{label} {count}" for label, (_key, count) in zip(shown, pairs, strict=True))


def _events_section(
    ctx: FlowContext, hooks: StatusHooks, directories: Sequence[EventDirectory], out: Prompter
) -> None:
    if not directories:
        _say(out, f"Blocks in the last {WINDOW_DAYS} days: no events directory is known.")
        return
    now = ctx.now()
    for directory in directories:
        source = f" ({escape_line(directory.source)})" if directory.source else ""
        _say(
            out,
            f"Blocks in the last {WINDOW_DAYS} days, events in {_path(directory.path)}{source}:",
        )
        summary = hooks.summarise_events(directory.path, now)
        if not summary.exists:
            _say(out, "  (no events directory)")
            continue
        if not summary.servers:
            _say(out, "  (no blocks)")
        for server in summary.servers:
            line = f"  {escape(server.server_id)}  {server.blocks} blocked"
            if server.kinds:
                line += f" ({_counts(server.kinds, _KIND_LABELS)})"
            if server.reasons:
                line += f"; most common reasons: {_counts(server.reasons)}"
            _say(out, line)
        if summary.lines_skipped:
            _say(out, f"  {summary.lines_skipped} malformed or oversized lines skipped")
        if summary.files_unreadable:
            _say(out, f"  {summary.files_unreadable} event files could not be read")
        if summary.truncated:
            _say(out, "  a size or line limit was reached: older events may be missing")


# --- status ------------------------------------------------------------------------------------


def status(
    ctx: FlowContext,
    hooks: StatusHooks,
    directories: Sequence[EventDirectory],
    out: Prompter,
) -> int:
    """Print the read-only report. 0 when it could be made, 1 if the state file is unusable."""
    exit_code = EXIT_OK
    try:
        state = load_state(ctx.data_root)
    except StateError as exc:
        _say(out, f"Cannot use the protected-state file: {escape_line(str(exc))}")
        _say(out, "Protected entries cannot be checked without it.")
        exit_code = EXIT_FAILED
    else:
        _files_section(ctx, out, state)
    _say(out)
    _policy_section(ctx, hooks, out)
    _say(out)
    _events_section(ctx, hooks, directories, out)
    return exit_code
