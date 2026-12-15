"""The guided flows ``discover``, ``protect`` and ``restore`` (Phase 5 plan 3.2, 4.6-4.11).

Pure orchestration over what the caller injects: the client adapters, the environment mapping,
the project, the data root (backups, state and the run lock), the policy path and policy
callbacks, a proxy finder and the ``Prompter``. Nothing here reads ``os.environ``, calls
``shutil.which`` or asks ``platformdirs``; ``clients.ui`` does, and tests inject their own.

Rules carried out here (ADR-0016):

- Consent (decision 5): one question per server, default no, then the masked diff and the
  starter policy, then one final confirmation. ``--dry-run`` asks nothing and writes nothing.
  The terminal check lives in ``clients.ui``: the flows never run their writing part without it.
- Display (decision 6): every value from a file is escaped; diffs are built from masked views
  of both sides (``display.masked_view``), never from raw lines.
- Writes (decision 7): one run lock, a backup before any file is written, a re-read just
  before each replace, re-planning at most ``fileio.MAX_ATTEMPTS`` times, verification after.
- Restore (decision 9): per file, the backups that hold its records are undone newest first,
  in memory, and the final bytes are written once against the bytes read at the start.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from mcp_security_proxy.clients._jsonconfig import project_wrap_problems
from mcp_security_proxy.clients.backup import (
    Backup,
    BackupError,
    BackupSource,
    RestoreAction,
    create_backup,
    load_backup,
    new_backup_id,
    plan_restore,
    plan_whole_file_restore,
)
from mcp_security_proxy.clients.diff import masked_diff
from mcp_security_proxy.clients.display import (
    escape,
    escape_line,
    lookalike_lines,
    masked_view,
    render_discover,
    render_entry,
)
from mcp_security_proxy.clients.edit import (
    PROXY_NAME,
    WrapRefused,
    current_entry_digest,
    derive_server_id,
    entry_body,
    is_already_wrapped,
    sanitise_server_id,
    separator_tail,
)
from mcp_security_proxy.clients.fileio import (
    MAX_ATTEMPTS,
    ConfigChangedError,
    LockHeldError,
    read_config,
    run_lock,
    write_config,
)
from mcp_security_proxy.clients.locations import OsFamily
from mcp_security_proxy.clients.model import (
    ClientAdapter,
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
    WrapSpec,
    fingerprint,
    sha256_hex,
)
from mcp_security_proxy.clients.privatefs import PrivateFileError, ensure_private_dir
from mcp_security_proxy.clients.state import (
    StateError,
    add_record,
    find_record,
    load_state,
    remove_record,
    save_state,
)
from mcp_security_proxy.core.identifiers import validate_server_id

__all__ = [
    "EXIT_FAILED",
    "EXIT_OK",
    "EXIT_USAGE",
    "PROJECT_OPTIONS_LABEL",
    "FlowContext",
    "PolicyCheck",
    "PolicyHooks",
    "discover",
    "locate_record",
    "protect",
    "read_client",
    "restore",
    "restore_whole_file",
]

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

# How an ``EntryReason.PROJECT_PROXY_OPTIONS`` entry is described in every command.
PROJECT_OPTIONS_LABEL = "proxy with project-supplied options"


@dataclass(frozen=True)
class PolicyCheck:
    """What the flows need to know about a valid policy."""

    # Server IDs that at least one rule names.
    ruled_ids: frozenset[str]
    # Whether the policy has an ``[approval]`` section (without one every escalation blocks).
    approval: bool


@dataclass(frozen=True)
class PolicyHooks:
    """Policy callbacks passed in by ``cli`` (``clients`` never imports ``policy``).

    ``check_file`` and ``check_text`` raise ``ValueError`` with a message that names no policy
    content when the policy is invalid.
    """

    check_file: Callable[[Path], PolicyCheck]
    check_text: Callable[[str], PolicyCheck]
    render_starter: Callable[[Sequence[str]], str]


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class FlowContext:
    """Everything a flow may use. ``project``, ``data_root`` and ``policy_path`` are absolute."""

    adapters: tuple[ClientAdapter, ...]
    env: Mapping[str, str]
    project: Path
    data_root: Path
    policy_path: Path
    find_proxy: Callable[[], str | None]
    policy: PolicyHooks
    tool_version: str
    os_family: OsFamily
    now: Callable[[], datetime] = _utc_now

    def adapter(self, client: ClientId) -> ClientAdapter:
        for adapter in self.adapters:
            if adapter.client is client:
                return adapter
        raise LookupError(f"no adapter for {client.value}")


# --- output ----------------------------------------------------------------------------------


def _say(out: Prompter, text: str = "") -> None:
    out.write(text + "\n")


def _path(path: Path) -> str:
    return escape(str(path))


def _message(exc: BaseException) -> str:
    return escape_line(str(exc))


def _where(location: ConfigLocation | ProtectedRecord) -> str:
    return f"{location.client.value} {location.scope.value} {_path(location.path)}"


def _before_write_notices(out: Prompter, targets: Iterable[tuple[ClientId, Scope]]) -> None:
    if any(c is ClientId.CLAUDE_CODE and s in {Scope.LOCAL, Scope.USER} for c, s in targets):
        # Claude Code rewrites this file while it runs (Phase 5 plan 4.8).
        _say(out, "Claude Code rewrites its user file while it runs: close every Claude Code")
        _say(out, "session before you confirm, or it may write its own copy over this change.")


def _project_notices(out: Prompter, targets: Iterable[tuple[ClientId, Scope]]) -> None:
    """Notices for project files (Phase 5 plan section 8; P5-00s spike, Consequences row 3)."""
    targets = list(targets)
    if not any(scope is Scope.PROJECT for _client, scope in targets):
        return
    _say(out, "A project file may be shared or tracked in version control: if this change is")
    _say(out, "committed, teammates who do not have mcp-security-proxy installed lose the server.")
    if any(c is ClientId.CLAUDE_CODE and s is Scope.PROJECT for c, s in targets):
        _say(out, "Claude Code will ask you to approve each wrapped project server again.")


def _after_write_notices(out: Prompter, clients: Iterable[ClientId]) -> None:
    clients = set(clients)
    if ClientId.CLAUDE_DESKTOP in clients:
        # Claude Desktop reads its file at start and does not overwrite it (ADR-0016, note on
        # Phase 5 revision 2; docs/research/phase-5/).
        _say(out, "Quit and restart Claude Desktop so that it loads the change.")
    if ClientId.CLAUDE_CODE in clients or ClientId.CODEX in clients or ClientId.GEMINI in clients:
        _say(out, "Clients load the change when they next start a session.")


def _show_diff(out: Prompter, client: ClientId, before: bytes, after: bytes) -> None:
    toml = client is ClientId.CODEX
    old, new = masked_view(before, toml=toml), masked_view(after, toml=toml)
    if old is None or new is None:
        # Showing raw lines could reveal secrets; a file that does not parse is shown as such.
        _say(out, "  (the file does not parse, so no masked diff can be shown)")
        return
    text = masked_diff(old, new, escape_line, before_label="current", after_label="new")
    _say(out, text if text else "  (no change)")


# --- reading ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Scan:
    documents: tuple[ConfigDocument, ...]
    unreadable: tuple[tuple[ConfigLocation, str], ...] = ()


def _mark_protected(document: ConfigDocument, state: ProtectedState) -> ConfigDocument:
    """Entries that start the proxy and have a state record are ``protected``."""
    entries = tuple(
        entry.model_copy(update={"state": EntryState.PROTECTED})
        if entry.state is EntryState.WRAPPED_UNMANAGED
        and document.location.writable
        and find_record(state, entry.path, entry.locator) is not None
        else entry
        for entry in document.entries
    )
    return dataclasses.replace(document, entries=entries)


def read_client(
    adapter: ClientAdapter, locations: Iterable[ConfigLocation]
) -> tuple[list[ConfigDocument], list[tuple[ConfigLocation, str]]]:
    """The documents of ``locations`` that exist, and those that cannot be read (error name)."""
    documents: list[ConfigDocument] = []
    unreadable: list[tuple[ConfigLocation, str]] = []
    for location in locations:
        try:
            documents.append(adapter.read(location))
        except FileNotFoundError:
            continue
        except OSError as exc:
            unreadable.append((location, type(exc).__name__))
    return documents, unreadable


def _scan(ctx: FlowContext, state: ProtectedState) -> _Scan:
    documents: list[ConfigDocument] = []
    unreadable: list[tuple[ConfigLocation, str]] = []
    for adapter in ctx.adapters:
        found, problems = read_client(adapter, adapter.locations(ctx.env, ctx.project))
        unreadable += problems
        documents += [_mark_protected(doc, state) for doc in adapter.resolve(found)]
    return _Scan(tuple(documents), tuple(unreadable))


def _report_project_options(out: Prompter, scan: _Scan) -> None:
    for document in scan.documents:
        for entry in document.entries:
            if entry.reason is EntryReason.PROJECT_PROXY_OPTIONS:
                where = f"{escape(entry.name)} in {_where(document.location)}"
                _say(out, f"Not covered ({PROJECT_OPTIONS_LABEL}): {where}")


def _report_unreadable(out: Prompter, scan: _Scan) -> None:
    for location, error in scan.unreadable:
        _say(out, f"Cannot read {_where(location)}: {escape_line(error)}")


# Why a file is never written (ADR-0016 decision 7), as (fixed code, explanation). Neither part
# carries text from the file.
_NOT_ROUND_TRIPPABLE = (
    "writing it would change bytes the client wrote, e.g. comments or formatting; "
    "it is never written"
)
_UNPARSEABLE = "the file does not parse, so no server in it can be read; it is never written"


def _never_written(document: ConfigDocument) -> tuple[str, str] | None:
    location = document.location
    if not location.writable:
        scope = location.scope.value
        return "read_only_scope", f"the {scope} scope is read-only; it is never written"
    if document.problem is EntryReason.UNPARSEABLE:
        return EntryReason.UNPARSEABLE.value, _UNPARSEABLE
    if document.problem is EntryReason.NOT_ROUND_TRIPPABLE:
        return EntryReason.NOT_ROUND_TRIPPABLE.value, _NOT_ROUND_TRIPPABLE
    return None


def _say_never_written(out: Prompter, verdict: str, document: ConfigDocument) -> None:
    """One line naming the file and why it is never written; no entry or value is listed."""
    why = _never_written(document)
    if why is not None:
        code, text = why
        _say(out, f"{verdict}: {_where(document.location)} ({code}): {text}")


def _load_state(ctx: FlowContext, out: Prompter) -> ProtectedState | None:
    try:
        return load_state(ctx.data_root)
    except StateError as exc:
        _say(out, f"Cannot use the protected-state file: {_message(exc)}")
        return None


# --- discover --------------------------------------------------------------------------------


def _report_lookalikes(out: Prompter, scan: _Scan) -> None:
    lines = lookalike_lines(entry.name for doc in scan.documents for entry in doc.entries)
    if lines:
        out.write("\n".join(lines) + "\n")


def discover(ctx: FlowContext, out: Prompter) -> int:
    """List every configuration file and server entry, masked and escaped. Writes nothing."""
    state = _load_state(ctx, out)
    scan = _scan(ctx, state if state is not None else ProtectedState())
    out.write(render_discover(scan.documents))
    _report_lookalikes(out, scan)
    _report_project_options(out, scan)
    _report_unreadable(out, scan)
    return EXIT_OK


# --- protect ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Choice:
    """One entry the user agreed to protect, with the ID and spec shown in the question."""

    document: ConfigDocument
    entry: ServerEntry
    server_id: str
    spec: WrapSpec

    @property
    def location(self) -> ConfigLocation:
        return self.document.location


@dataclass(frozen=True)
class _FilePlan:
    """The new bytes of one file and the choices they carry out."""

    path: Path
    base: bytes = field(repr=False)
    new: bytes = field(repr=False)
    # The documents (one per scope of this file) the plan was made from.
    documents: tuple[ConfigDocument, ...]
    choices: tuple[_Choice, ...]

    @property
    def base_sha(self) -> str:
        return sha256_hex(self.base)

    @property
    def client(self) -> ClientId:
        return self.documents[0].location.client


def _offerable(document: ConfigDocument, entry: ServerEntry) -> bool:
    return (
        document.writable
        and entry.transport is Transport.STDIO
        and entry.state is EntryState.UNPROTECTED
    )


def _report_not_offered(out: Prompter, scan: _Scan) -> None:
    """Say why a file with stdio entries (or one that does not parse) is not offered (4.8)."""
    for document in scan.documents:
        if document.writable:
            continue
        held_back = any(
            entry.transport is Transport.STDIO
            and entry.state is EntryState.NOT_SUPPORTED
            and not is_already_wrapped(entry)
            for entry in document.entries
        )
        broken = document.location.writable and document.problem is EntryReason.UNPARSEABLE
        if held_back or broken:
            _say_never_written(out, "Not offered", document)


def _record_fingerprint(record: ProtectedRecord) -> str | None:
    command = record.original_entry.get("command")
    args = record.original_entry.get("args", [])
    if not isinstance(command, str) or not isinstance(args, list):
        return None
    if not all(isinstance(arg, str) for arg in args):
        return None
    return fingerprint(command, [str(arg) for arg in args])


def _taken_ids(state: ProtectedState) -> dict[str, str]:
    """Server IDs in use, mapped to their upstream's fingerprint (Phase 5 plan 4.5)."""
    taken: dict[str, str] = {}
    for record in state.records:
        # A record whose original has no usable command still owns its ID: no fingerprint
        # can match it.
        taken.setdefault(record.server_id, _record_fingerprint(record) or "-")
    return taken


def _in_virtualenv(proxy: str) -> bool:
    return any((parent / "pyvenv.cfg").is_file() for parent in Path(proxy).parents)


def _spec(scope: Scope, server_id: str, proxy: str | None, policy: Path) -> WrapSpec:
    if scope is Scope.PROJECT:
        # No machine path in a file that may be committed (ADR-0016 decision 3).
        return WrapSpec(proxy_command=PROXY_NAME, server_id=server_id)
    if proxy is None:
        raise WrapRefused("the proxy was not found on PATH")
    return WrapSpec(proxy_command=proxy, server_id=server_id, policy=policy)


def _plan_file(
    ctx: FlowContext,
    path: Path,
    documents: Sequence[ConfigDocument],
    choices: Sequence[_Choice],
    out: Prompter,
) -> _FilePlan | None:
    """Wrap every choice of one file in turn, in memory. ``None`` if nothing could be wrapped."""
    base = documents[0].raw
    if any(document.raw != base for document in documents):
        _say(out, f"{_path(path)} changed while it was read; run protect again.")
        return None
    current = base
    done: list[_Choice] = []
    for choice in choices:
        adapter = ctx.adapter(choice.location.client)
        try:
            # The bytes so far, parsed as this entry's file (scope), for the next wrap.
            document = adapter.parse(choice.location, current)
            current = adapter.wrap(document, choice.entry, choice.spec)
        except WrapRefused as exc:
            name = escape(choice.entry.name)
            _say(out, f"Cannot protect {name} in {_path(path)}: {_message(exc)}")
            continue
        done.append(choice)
    if not done:
        return None
    return _FilePlan(path, base, current, tuple(documents), tuple(done))


def _group_by_path(choices: Iterable[_Choice]) -> dict[Path, list[_Choice]]:
    grouped: dict[Path, list[_Choice]] = {}
    for choice in choices:
        grouped.setdefault(choice.location.path, []).append(choice)
    return grouped


def _ask_servers(
    ctx: FlowContext,
    out: Prompter,
    candidates: Sequence[tuple[ConfigDocument, ServerEntry]],
    state: ProtectedState,
    proxy: str | None,
    *,
    dry_run: bool,
) -> list[_Choice]:
    taken = _taken_ids(state)
    choices: list[_Choice] = []
    for document, entry in candidates:
        if entry.fingerprint is None:  # an unprotected stdio entry always has one
            continue
        server_id = derive_server_id(entry.name, entry.fingerprint, entry.client, taken)
        _say(out)
        _say(out, _where(document.location))
        _say(out, render_entry(entry))
        _say(out, f"    server ID: {server_id}")
        if not entry.effective:
            _say(out, "    warning: another scope defines a server with this name and the client")
            _say(
                out, "    uses that one; protecting this entry has no effect while it is shadowed."
            )
        question = f"Protect {escape(entry.name)} as server ID {server_id}?"
        if dry_run:
            _say(out, f"{question} (dry run: shown as if answered yes)")
        elif not out.confirm(question):
            continue
        taken[server_id] = entry.fingerprint
        spec = _spec(document.location.scope, server_id, proxy, ctx.policy_path)
        choices.append(_Choice(document, entry, server_id, spec))
    return choices


def _policy_plan(
    ctx: FlowContext, out: Prompter, server_ids: Sequence[str]
) -> tuple[bool, str | None]:
    """Check the policy that will apply. Returns ``(ok, starter text to write or None)``."""
    path = ctx.policy_path
    if path.exists():
        try:
            check = ctx.policy.check_file(path)
        except ValueError as exc:
            _say(out, f"The policy {_path(path)} is not valid: {_message(exc)}")
            _say(out, "Fix it first (mcp-security-proxy policy validate PATH); nothing changed.")
            return False, None
        _say(out)
        _say(out, f"Policy: {_path(path)} (kept as it is; protect never edits a policy).")
        unruled = sorted(set(server_ids) - check.ruled_ids)
        if unruled:
            _say(out, "No rule names these server IDs yet, so their tool calls follow the")
            _say(out, "policy defaults: " + ", ".join(unruled))
        if not check.approval:
            _say(out, "warning: the policy has no [approval] section, so every tool call that")
            _say(out, "needs approval is blocked.")
        return True, None
    try:
        text = ctx.policy.render_starter(sorted(set(server_ids)))
        ctx.policy.check_text(text)
    except ValueError as exc:
        # Never wrap anything without a valid policy (ADR-0016 decision 11).
        _say(out, f"The starter policy would not be valid ({_message(exc)}); nothing changed.")
        return False, None
    _say(out)
    _say(out, f"No policy exists yet. This starter policy will be written to {_path(path)}:")
    for line in text.splitlines():
        _say(out, "  " + escape_line(line))
    return True, text


def protect(ctx: FlowContext, out: Prompter, *, dry_run: bool) -> int:
    """Wrap the stdio entries the user picks (ADR-0016). The caller checked for a terminal."""
    state = _load_state(ctx, out)
    if state is None:
        return EXIT_FAILED
    scan = _scan(ctx, state)
    _report_unreadable(out, scan)
    candidates = [
        (document, entry)
        for document in scan.documents
        for entry in document.entries
        if _offerable(document, entry)
    ]
    for document in scan.documents:
        for entry in document.entries:
            where = f"{escape(entry.name)} in {_where(document.location)}"
            if entry.state is EntryState.PROTECTED:
                _say(out, f"Already protected: {where}")
            elif entry.state is EntryState.WRAPPED_UNMANAGED:
                _say(out, f"Already starts the proxy (no record of protect): {where}")
    _report_project_options(out, scan)
    _report_not_offered(out, scan)
    if not candidates:
        _say(out, "No unprotected local (stdio) server was found; nothing to change.")
        return EXIT_OK

    proxy = ctx.find_proxy()
    if any(document.location.scope is not Scope.PROJECT for document, _ in candidates):
        if proxy is None:
            # User and local files name the proxy by absolute path (ADR-0016 decision 3).
            _say(out, "mcp-security-proxy was not found on PATH, so servers in user and local")
            _say(out, "files cannot be protected. Install the proxy so that the")
            _say(out, "mcp-security-proxy command is on PATH (from a checkout:")
            _say(out, "uv tool install <path to checkout>), then run protect again.")
            candidates = [c for c in candidates if c[0].location.scope is Scope.PROJECT]
            if not candidates:
                return EXIT_FAILED
        elif _in_virtualenv(proxy):
            _say(out, f"warning: the proxy {_path(Path(proxy))} is inside a virtual environment;")
            _say(out, "the protected servers stop starting if that environment is removed.")

    choices = _ask_servers(ctx, out, candidates, state, proxy, dry_run=dry_run)
    if not choices:
        _say(out, "No server selected; nothing was changed.")
        return EXIT_OK

    plans: list[_FilePlan] = []
    for path, group in _group_by_path(choices).items():
        documents = [d for d in scan.documents if d.location.path == path]
        plan = _plan_file(ctx, path, documents, group, out)
        if plan is not None:
            plans.append(plan)
    if not plans:
        _say(out, "Nothing can be protected; nothing was changed.")
        return EXIT_FAILED
    server_ids = [choice.server_id for plan in plans for choice in plan.choices]
    ok, starter = _policy_plan(ctx, out, server_ids)
    if not ok:
        return EXIT_FAILED
    for plan in plans:
        _say(out)
        _say(out, f"Changes to {_path(plan.path)} (environment values and credentials masked):")
        _show_diff(out, plan.client, plan.base, plan.new)
    _say(out)
    _project_notices(out, [(c.location.client, c.location.scope) for p in plans for c in p.choices])
    if dry_run:
        _say(out, "Dry run: nothing was written.")
        return EXIT_OK
    _before_write_notices(
        out, [(d.location.client, d.location.scope) for p in plans for d in p.documents]
    )
    if not out.confirm("Write these changes?"):
        _say(out, "Nothing was written.")
        return EXIT_OK
    return _apply_protect(ctx, out, scan, plans, starter)


def _write_starter_policy(ctx: FlowContext, out: Prompter, text: str) -> bool:
    """Create the starter policy; never overwrite a policy that appeared meanwhile."""
    path = ctx.policy_path
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError:
        try:
            ctx.policy.check_file(path)
        except ValueError as exc:
            _say(out, f"A policy appeared at {_path(path)} and is not valid: {_message(exc)}")
            _say(out, "Nothing was changed.")
            return False
        _say(out, f"A policy appeared at {_path(path)} meanwhile; it is kept as it is.")
        return True
    except OSError as exc:
        _say(out, f"Cannot write the starter policy: {_message(exc)}; nothing was changed.")
        return False
    _say(out, f"Wrote the starter policy {_path(path)}.")
    return True


def _posix_mode(path: Path) -> int | None:
    try:
        return os.stat(path).st_mode
    except OSError:
        return None


def _source(plan: _FilePlan) -> BackupSource:
    location = plan.documents[0].location
    return BackupSource(
        client=location.client,
        scope=location.scope,
        path=plan.path,
        original=plan.base,
        sha256_after=sha256_hex(plan.new),
        servers=tuple(choice.server_id for choice in plan.choices),
        posix_mode=_posix_mode(plan.path),
    )


def _replan(ctx: FlowContext, out: Prompter, scan: _Scan, plan: _FilePlan) -> _FilePlan | None:
    """Re-read a file that changed under the plan and wrap the same entries again.

    The user agreed to wrap these entries as they were listed; an entry whose command or
    arguments changed, or that is no longer unprotected, is left alone.
    """
    adapter = ctx.adapter(plan.client)
    documents, problems = read_client(adapter, [d.location for d in plan.documents])
    if problems or len(documents) != len(plan.documents):
        _say(out, f"Cannot read {_path(plan.path)} again; it was not written.")
        return None
    others = [
        d
        for d in scan.documents
        if d.location.client is plan.client and d.location.path != plan.path
    ]
    resolved = [d for d in adapter.resolve([*others, *documents]) if d.location.path == plan.path]
    choices: list[_Choice] = []
    for choice in plan.choices:
        document = next(d for d in resolved if d.location == choice.location)
        entry = next((e for e in document.entries if e.locator == choice.entry.locator), None)
        if (
            entry is None
            or entry.fingerprint != choice.entry.fingerprint
            or not _offerable(document, entry)
        ):
            name = escape(choice.entry.name)
            _say(out, f"{name} changed in {_path(plan.path)} meanwhile; it was not protected.")
            continue
        choices.append(dataclasses.replace(choice, document=document, entry=entry))
    if not choices:
        return None
    return _plan_file(ctx, plan.path, resolved, choices, out)


def _write_with_replan(
    ctx: FlowContext, out: Prompter, scan: _Scan, plan: _FilePlan, backup_id: str
) -> tuple[_FilePlan, str] | None:
    """Write one file, planning again if it changed (at most ``MAX_ATTEMPTS`` attempts)."""
    attempt = 1
    while True:
        try:
            write_config(plan.path, plan.base_sha, plan.new)
            return plan, backup_id
        except ConfigChangedError:
            pass
        except OSError as exc:  # refused (hard link, read-only), verify failure, file gone
            _say(out, f"Cannot write {_path(plan.path)}: {_message(exc)}")
            return None
        if attempt >= MAX_ATTEMPTS:
            _say(out, f"{_path(plan.path)} kept changing; it was not written. Run protect again.")
            return None
        attempt += 1
        _say(out, f"{_path(plan.path)} changed since it was read; planning again.")
        replanned = _replan(ctx, out, scan, plan)
        if replanned is None:
            return None
        plan = replanned
        try:
            # The first backup holds the bytes the old plan was made from; restore must find
            # the bytes this write replaces.
            backup_id = create_backup(
                ctx.data_root, [_source(plan)], tool_version=ctx.tool_version, now=ctx.now()
            ).backup_id
        except (OSError, BackupError) as exc:
            _say(out, f"Cannot back up {_path(plan.path)}: {_message(exc)}; it was not written.")
            return None


def _new_records(
    ctx: FlowContext, out: Prompter, plan: _FilePlan, backup_id: str
) -> tuple[list[ProtectedRecord], bool]:
    """Records for a written file, from the file read back (``wrapped_digest``)."""
    adapter = ctx.adapter(plan.client)
    records: list[ProtectedRecord] = []
    complete = True
    reread: dict[ConfigLocation, ConfigDocument] = {}
    created = ctx.now()
    for choice in plan.choices:
        location = choice.location
        try:
            if location not in reread:
                reread[location] = adapter.read(location)
        except OSError as exc:
            _say(out, f"Cannot read {_path(plan.path)} back: {_message(exc)}")
            return records, False
        locator = choice.entry.locator
        digest = current_entry_digest(reread[location], locator)
        base = next(d for d in plan.documents if d.location == location)
        original = entry_body(base, locator)
        if digest is None or original is None:
            _say(
                out,
                f"{escape(choice.entry.name)} is missing from {_path(plan.path)} after the write.",
            )
            complete = False
            continue
        records.append(
            ProtectedRecord(
                server_id=choice.server_id,
                client=location.client,
                scope=location.scope,
                path=location.path,
                locator=locator,
                name=choice.entry.name,
                original_entry=original,
                wrapped_digest=digest,
                backup_id=backup_id,
                created_at=created,
            )
        )
    return records, complete


def _apply_protect(
    ctx: FlowContext,
    out: Prompter,
    scan: _Scan,
    plans: Sequence[_FilePlan],
    starter: str | None,
) -> int:
    try:
        ensure_private_dir(ctx.data_root)
        with run_lock(ctx.data_root):
            return _protect_locked(ctx, out, scan, plans, starter)
    except LockHeldError as exc:
        _say(out, f"{_message(exc)}; nothing was changed.")
        return EXIT_FAILED
    except PrivateFileError as exc:
        _say(out, f"Cannot use the data directory {_path(ctx.data_root)}: {_message(exc)}")
        return EXIT_FAILED


def _protect_locked(
    ctx: FlowContext,
    out: Prompter,
    scan: _Scan,
    plans: Sequence[_FilePlan],
    starter: str | None,
) -> int:
    # Read again under the lock: another run may have finished since the plan was made.
    state = _load_state(ctx, out)
    if state is None:
        return EXIT_FAILED
    if starter is not None and not _write_starter_policy(ctx, out, starter):
        return EXIT_FAILED
    try:
        manifest = create_backup(
            ctx.data_root, [_source(p) for p in plans], tool_version=ctx.tool_version, now=ctx.now()
        )
    except (OSError, BackupError, ValueError) as exc:
        _say(out, f"Cannot create the backup: {_message(exc)}; no configuration was changed.")
        return EXIT_FAILED
    _say(out, f"Backup {manifest.backup_id} created.")
    protected: list[ProtectedRecord] = []
    failed = False
    for plan in plans:
        written = _write_with_replan(ctx, out, scan, plan, manifest.backup_id)
        if written is None:
            failed = True
            continue
        records, complete = _new_records(ctx, out, *written)
        failed = failed or not complete
        for record in records:
            if find_record(state, record.path, record.locator) is not None:
                # A record left behind for an entry that was later unwrapped by hand.
                state = remove_record(state, record.path, record.locator)
            state = add_record(state, record)
        try:
            save_state(ctx.data_root, state)
        except (OSError, StateError) as exc:
            _say(
                out, f"{_path(plan.path)} was written but the state was not saved: {_message(exc)}"
            )
            failed = True
            continue
        protected += records
    if protected:
        _say(out)
        _say(out, "Protected:")
        for record in protected:
            name = escape(record.name)
            _say(out, f"  {name} as server ID {record.server_id} in {_where(record)}")
        _say(out, f"Policy: {_path(ctx.policy_path)}")
        # Restore before uninstalling: entries left wrapped would name a missing command (PX-01).
        _say(out, "To undo, run mcp-security-proxy restore before you uninstall the proxy")
        _say(out, "(one server: mcp-security-proxy restore ID).")
        _after_write_notices(out, {record.client for record in protected})
    return EXIT_FAILED if failed else EXIT_OK


# --- restore ---------------------------------------------------------------------------------


def _policy_note(ctx: FlowContext, out: Prompter) -> None:
    if ctx.policy_path.exists():
        _say(out, f"The policy is kept: {_path(ctx.policy_path)} (restore never deletes it).")


class _Backups:
    """Backups loaded once per run; a backup that fails verification is ``None``."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._loaded: dict[str, Backup | None] = {}
        self.problems: dict[str, str] = {}

    def get(self, backup_id: str) -> Backup | None:
        if backup_id not in self._loaded:
            try:
                self._loaded[backup_id] = load_backup(self._root, backup_id)
            except BackupError as exc:
                self._loaded[backup_id] = None
                self.problems[backup_id] = str(exc)
        return self._loaded[backup_id]


def locate_record(
    ctx: FlowContext, record: ProtectedRecord, *, writable_only: bool
) -> ConfigLocation | None:
    """The location of a record's file, as its adapter names it now.

    A record keeps client, scope, path and locator; the location (with its project root) is
    found again through the adapter: a local entry's project is the key in its locator, a
    project file sits inside its project. ``None`` when the client no longer lists the file
    (for example a Codex project that is no longer trusted), or, with ``writable_only``, when
    the file is never written.
    """
    candidates: list[Path | None]
    if record.scope is Scope.LOCAL:
        candidates = [Path(record.locator[1])] if len(record.locator) > 1 else []
    elif record.scope is Scope.PROJECT:
        candidates = list(record.path.parents)
    else:
        candidates = [None]
    adapter = ctx.adapter(record.client)
    for project in candidates:
        try:
            found = adapter.locations(ctx.env, project)
        except ValueError:  # not an absolute path on this system
            continue
        for location in found:
            if (location.scope, location.path) == (record.scope, record.path):
                return location if location.writable or not writable_only else None
    return None


class _Files:
    """Where each state record's writable file is (``locate_record``, cached per run)."""

    def __init__(self, ctx: FlowContext) -> None:
        self._ctx = ctx
        self._found: dict[tuple[ClientId, Scope, Path, str], ConfigLocation | None] = {}

    def location(self, record: ProtectedRecord) -> ConfigLocation | None:
        project_key = record.locator[1] if record.scope is Scope.LOCAL else ""
        key = (record.client, record.scope, record.path, project_key)
        if key not in self._found:
            self._found[key] = locate_record(self._ctx, record, writable_only=True)
        return self._found[key]

    def document(self, record: ProtectedRecord, raw: bytes) -> ConfigDocument | None:
        location = self.location(record)
        if location is None:
            return None
        return self._ctx.adapter(record.client).parse(location, raw)

    def digest(self, record: ProtectedRecord, raw: bytes) -> str | None:
        document = self.document(record, raw)
        if document is None or document.data is None:
            return None
        return current_entry_digest(document, record.locator)

    def parses(self, record: ProtectedRecord, raw: bytes) -> bool:
        """Whether ``raw`` parses as ``record``'s file. Only then can an entry be called gone."""
        document = self.document(record, raw)
        return (
            document is not None
            and document.data is not None
            and document.problem is not EntryReason.UNPARSEABLE
        )


@dataclass
class _Chain:
    """The outcome of undoing a file's backups in memory, newest first."""

    final: bytes = field(repr=False)
    restored: list[ProtectedRecord] = field(default_factory=list)
    refused: list[ProtectedRecord] = field(default_factory=list)
    gone: list[ProtectedRecord] = field(default_factory=list)
    # In a file that does not parse: never unwrapped, never removed.
    unparseable: list[ProtectedRecord] = field(default_factory=list)
    already: list[ProtectedRecord] = field(default_factory=list)
    failed: list[tuple[ProtectedRecord, str]] = field(default_factory=list)


def _classify(
    files: _Files, raw: bytes, records: Sequence[ProtectedRecord]
) -> tuple[RestoreAction, list[ProtectedRecord], list[ProtectedRecord]]:
    unchanged = [r for r in records if files.digest(r, raw) == r.wrapped_digest]
    edited = [r for r in records if r not in unchanged]
    action = RestoreAction.REFUSE_UNLESS_FORCE if edited else RestoreAction.ENTRIES
    return action, unchanged, edited


def _chain(
    ctx: FlowContext,
    files: _Files,
    backups: _Backups,
    path: Path,
    current: bytes,
    selected: Sequence[ProtectedRecord],
    every_record: Sequence[ProtectedRecord],
    *,
    force: bool,
) -> _Chain:
    """Undo, in memory, the backups holding ``selected`` records of ``path``, newest first.

    Each step gives ``plan_restore`` only that backup's records (ADR-0016 decision 9). A step
    writes the backup's original bytes back only when every record of that backup for this file
    is being restored and no other record names this file: writing the original back would
    also unwrap the entries of those records. Otherwise its entries are restored one by one.
    """
    result = _Chain(final=current)
    chosen = {(r.path, r.locator) for r in selected}
    partial = any(r.path == path and (r.path, r.locator) not in chosen for r in every_record)
    groups: dict[str, list[ProtectedRecord]] = {}
    for record in selected:
        groups.setdefault(record.backup_id, []).append(record)

    def newest(backup_id: str) -> tuple[datetime, str]:
        backup = backups.get(backup_id)
        if backup is not None:
            return backup.manifest.created_at, backup_id
        return max(r.created_at for r in groups[backup_id]), backup_id

    for backup_id in sorted(groups, key=newest, reverse=True):
        records = groups[backup_id]
        snapshot = result.final
        backup = backups.get(backup_id)
        backup_file = None
        if backup is not None:
            try:
                backup_file = backup.file(path)
            except KeyError:
                backup_file = None
        if backup is None or backup_file is None:
            action, unchanged, edited = _classify(files, snapshot, records)
        else:
            digest_of = functools.partial(files.digest, raw=snapshot)
            plan = plan_restore(snapshot, backup_file, records, digest_of)
            action, unchanged, edited = plan.action, list(plan.unchanged), list(plan.edited)
            if action is RestoreAction.WHOLE_FILE and partial:
                action, unchanged, edited = _classify(files, snapshot, records)
        if action is RestoreAction.ALREADY_RESTORED:
            result.already += records
            continue
        if action is RestoreAction.WHOLE_FILE and backup is not None:
            result.final = backup.originals[path]
            result.restored += records
            continue
        targets = list(unchanged)
        for record in edited:
            if not force:
                result.refused.append(record)
            elif not files.parses(record, snapshot):
                result.unparseable.append(record)
            elif files.digest(record, snapshot) is None:
                result.gone.append(record)
            else:
                targets.append(record)
        for record in targets:
            document = files.document(record, result.final)
            if document is None:
                result.failed.append((record, "the client no longer lists this file"))
                continue
            try:
                result.final = ctx.adapter(record.client).unwrap(document, record)
            except ValueError as exc:  # WrapRefused
                result.failed.append((record, str(exc)))
                continue
            result.restored.append(record)
    return result


def _flag_server_id(args: Sequence[str]) -> str | None:
    for index, item in enumerate(args):
        if item == "--":
            return None
        if item == "--server-id" and index + 1 < len(args):
            try:
                return validate_server_id(args[index + 1])
            except ValueError:
                return None
    return None


def _say_unparseable(out: Prompter, record: ProtectedRecord) -> None:
    code = EntryReason.UNPARSEABLE.value
    _say(out, f"Not restored: {_where(record)} ({code}): {_UNPARSEABLE}")


def _unmanaged_id(entry: ServerEntry) -> str:
    return _flag_server_id(entry.args) or sanitise_server_id(entry.name)


def _rebuildable(entry: ServerEntry, state: ProtectedState) -> bool:
    """A wrapped entry no state record describes, including one passing project options."""
    if entry.state is EntryState.WRAPPED_UNMANAGED:
        return True
    return (
        entry.reason is EntryReason.PROJECT_PROXY_OPTIONS
        and find_record(state, entry.path, entry.locator) is None
    )


def _unmanaged_records(
    ctx: FlowContext, out: Prompter, scan: _Scan, state: ProtectedState, wanted: set[str]
) -> list[ProtectedRecord]:
    """Stand-in records for wrapped entries no state record describes (ADR-0016 decision 9).

    The original is rebuilt from the arguments after ``--``. The records are never saved.
    """
    records: list[ProtectedRecord] = []
    for document in scan.documents:
        if not document.writable:
            # A hand-wrapped entry here is never rebuilt: say why, per file (ADR-0016 decision 7).
            if any(
                entry.transport is Transport.STDIO
                and is_already_wrapped(entry)
                and (not wanted or _unmanaged_id(entry) in wanted)
                for entry in document.entries
            ):
                _say_never_written(out, "Not restored", document)
            continue
        for entry in document.entries:
            if not _rebuildable(entry, state):
                continue
            server_id = _unmanaged_id(entry)
            if wanted and server_id not in wanted:
                continue
            tail = separator_tail(entry.args)
            digest = current_entry_digest(document, entry.locator)
            if not tail or not isinstance(tail[0], str) or not tail[0] or digest is None:
                name = escape(entry.name)
                _say(out, f"{name} in {_where(document.location)} starts the proxy without an")
                _say(out, "upstream command after '--'; it cannot be rebuilt.")
                continue
            problems = project_wrap_problems(entry.command or "", entry.args)
            if entry.reason is EntryReason.PROJECT_PROXY_OPTIONS and problems:
                where = f"{escape(entry.name)} in {_where(document.location)}"
                _say(out, f"{where} is not the form protect writes in a project file:")
                _say(out, f"  {', '.join(problems)} (values not shown); restore drops them.")
            records.append(
                ProtectedRecord(
                    server_id=server_id,
                    client=entry.client,
                    scope=entry.scope,
                    path=entry.path,
                    locator=entry.locator,
                    name=entry.name,
                    original_entry={"command": tail[0], "args": [str(a) for a in tail[1:]]},
                    wrapped_digest=digest,
                    backup_id=new_backup_id(ctx.now()),
                    created_at=ctx.now(),
                )
            )
    return records


@dataclass(frozen=True)
class _RestoreFile:
    path: Path
    current: bytes = field(repr=False)
    final: bytes = field(repr=False)
    # State records to remove once the file is verified (restored, gone or already restored).
    remove: tuple[ProtectedRecord, ...]
    # Every record carried out here, stand-ins included, for the summary.
    done: tuple[ProtectedRecord, ...]

    @property
    def changes(self) -> bool:
        return self.final != self.current


def restore(
    ctx: FlowContext,
    out: Prompter,
    *,
    server_ids: Sequence[str] = (),
    dry_run: bool = False,
    force: bool = False,
) -> int:
    """Undo ``protect`` for the chosen servers (all by default). The caller checked the TTY."""
    state = _load_state(ctx, out)
    if state is None:
        return EXIT_FAILED
    scan = _scan(ctx, state)
    _report_unreadable(out, scan)
    wanted = set(server_ids)
    selected = [r for r in state.records if not wanted or r.server_id in wanted]
    stand_ins = _unmanaged_records(ctx, out, scan, state, wanted)
    failed = False
    for server_id in sorted(wanted - {r.server_id for r in [*selected, *stand_ins]}):
        _say(out, f"No protected server has the ID {escape(server_id)}.")
        failed = True

    known = _Files(ctx)
    by_path: dict[Path, list[ProtectedRecord]] = {}
    for record in [*selected, *stand_ins]:
        if known.location(record) is None:
            _say(out, f"{escape(record.name)} in {_where(record)}: the client no longer lists")
            _say(out, "this file (for example, a project that is no longer trusted); not restored.")
            failed = True
            continue
        by_path.setdefault(record.path, []).append(record)
    backups = _Backups(ctx.data_root)
    currents: dict[Path, bytes] = {}
    offers: list[ProtectedRecord] = []
    stale: list[ProtectedRecord] = []
    for path, records in by_path.items():
        try:
            currents[path], _sha = read_config(path)
        except FileNotFoundError:
            _say(
                out, f"{_path(path)} no longer exists; its protected entries are left as recorded."
            )
            continue
        except OSError as exc:
            _say(out, f"Cannot read {_path(path)}: {_message(exc)}")
            failed = True
            continue
        if not all(known.parses(r, currents[path]) for r in records):
            # Nothing in it can be checked: no entry is unwrapped and no record removed, with or
            # without --force.
            _say_unparseable(out, records[0])
            del currents[path]
            failed = True
            continue
        real = [r for r in records if r not in stand_ins]
        chain = _chain(ctx, known, backups, path, currents[path], real, state.records, force=False)
        stale += chain.already
        for record in chain.refused:
            name = escape(record.name)
            _say(out, f"{name} (server ID {record.server_id}) in {_where(record)}: the wrapped")
            _say(out, "entry was edited or removed after protect.")
            if force:
                offers.append(record)
            else:
                _say(out, "  Not restored; run restore with --force to restore it anyway.")
                failed = True
        for record, why in chain.failed:
            _say(out, f"Cannot restore {escape(record.name)}: {escape_line(why)}")
            failed = True
        offers += chain.restored
        offers += [r for r in records if r in stand_ins]
    for backup_id, problem in backups.problems.items():
        _say(out, f"Backup {escape(backup_id)} cannot be used ({escape_line(problem)});")
        _say(out, "its entries are restored one by one where they are unchanged.")
    for record in stale:
        _say(out, f"{escape(record.name)} in {_where(record)} is already restored.")
    if not offers and not stale:
        _say(out, "Nothing to restore.")
        _policy_note(ctx, out)
        return EXIT_FAILED if failed else EXIT_OK

    accepted: list[ProtectedRecord] = []
    for record in offers:
        _say(out)
        _say(out, _where(record))
        line = f"  {escape(record.name)}  server ID {record.server_id}"
        if record in stand_ins:
            line += "  (no state record: rebuilt from the arguments after '--')"
        _say(out, line)
        question = f"Restore {escape(record.name)} (server ID {record.server_id})?"
        if dry_run:
            _say(out, f"{question} (dry run: shown as if answered yes)")
            accepted.append(record)
        elif out.confirm(question):
            accepted.append(record)

    files: list[_RestoreFile] = []
    for path, current in currents.items():
        chosen = [r for r in accepted if r.path == path]
        file_stale = [r for r in stale if r.path == path]
        if not chosen and not file_stale:
            continue
        real = [r for r in chosen if r not in stand_ins]
        chain = _chain(ctx, known, backups, path, current, real, state.records, force=force)
        done = list(chain.restored)
        for record in (r for r in chosen if r in stand_ins):
            document = known.document(record, chain.final)
            try:
                if document is None:
                    raise ValueError("the client no longer lists this file")
                chain.final = ctx.adapter(record.client).unwrap(document, record)
            except ValueError as exc:
                _say(out, f"Cannot rebuild {escape(record.name)}: {_message(exc)}")
                failed = True
                continue
            done.append(record)
        for record, why in chain.failed:
            _say(out, f"Cannot restore {escape(record.name)}: {escape_line(why)}")
            failed = True
        for record in chain.unparseable:
            _say_unparseable(out, record)
            failed = True
        for record in chain.gone:
            _say(
                out, f"{escape(record.name)} is no longer in {_path(path)}; its record is removed."
            )
        remove = (*chain.restored, *chain.gone, *chain.already, *file_stale)
        plan = _RestoreFile(path, current, chain.final, remove, tuple(done))
        files.append(plan)
        if plan.changes:
            _say(out)
            _say(out, f"Changes to {_path(path)} (environment values and credentials masked):")
            _show_diff(out, done[0].client if done else remove[0].client, current, chain.final)
    _say(out)
    if dry_run:
        _say(out, "Dry run: nothing was written.")
        _policy_note(ctx, out)
        return EXIT_OK
    if not files:
        _say(out, "No server selected; nothing was changed.")
        _policy_note(ctx, out)
        return EXIT_FAILED if failed else EXIT_OK
    writing = [f for f in files if f.changes]
    if writing:
        _before_write_notices(out, [(r.client, r.scope) for f in writing for r in f.done])
        if not out.confirm("Write these changes?"):
            _say(out, "Nothing was written.")
            return EXIT_OK
    status = _apply_restore(ctx, out, files)
    _policy_note(ctx, out)
    return EXIT_FAILED if failed else status


def _apply_restore(ctx: FlowContext, out: Prompter, files: Sequence[_RestoreFile]) -> int:
    try:
        ensure_private_dir(ctx.data_root)
        with run_lock(ctx.data_root):
            return _restore_locked(ctx, out, files)
    except LockHeldError as exc:
        _say(out, f"{_message(exc)}; nothing was changed.")
        return EXIT_FAILED
    except PrivateFileError as exc:
        _say(out, f"Cannot use the data directory {_path(ctx.data_root)}: {_message(exc)}")
        return EXIT_FAILED


def _restore_locked(ctx: FlowContext, out: Prompter, files: Sequence[_RestoreFile]) -> int:
    state = _load_state(ctx, out)
    if state is None:
        return EXIT_FAILED
    failed = False
    restored: list[ProtectedRecord] = []
    for plan in files:
        if plan.changes:
            try:
                # One write of the final bytes, against the bytes read at the start.
                write_config(plan.path, sha256_hex(plan.current), plan.final)
            except ConfigChangedError:
                _say(out, f"{_path(plan.path)} changed since it was read; it was not written.")
                _say(out, "Run restore again.")
                failed = True
                continue
            except OSError as exc:
                _say(out, f"Cannot write {_path(plan.path)}: {_message(exc)}")
                failed = True
                continue
        # Only after a verified write (write_config reads the bytes back).
        for record in plan.remove:
            with contextlib.suppress(KeyError):
                state = remove_record(state, record.path, record.locator)
        try:
            save_state(ctx.data_root, state)
        except (OSError, StateError) as exc:
            _say(
                out, f"{_path(plan.path)} was restored but the state was not saved: {_message(exc)}"
            )
            failed = True
        restored += plan.done
    if restored:
        _say(out, "Restored:")
        for record in restored:
            _say(out, f"  {escape(record.name)} (server ID {record.server_id}) in {_where(record)}")
        _after_write_notices(out, {record.client for record in restored})
    return EXIT_FAILED if failed else EXIT_OK


# --- restore --backup ID --whole-file --------------------------------------------------------


def _stale_after(
    known: _Files, state: ProtectedState, path: Path, restored: bytes
) -> tuple[ProtectedRecord, ...]:
    """Records of ``path`` that no longer describe the file once ``restored`` is in place.

    A record whose file the client no longer lists, or whose restored bytes do not parse, cannot
    be checked and is kept.
    """
    return tuple(
        record
        for record in state.records
        if record.path == path
        and known.location(record) is not None
        and known.parses(record, restored)
        and known.digest(record, restored) != record.wrapped_digest
    )


def restore_whole_file(ctx: FlowContext, out: Prompter, *, backup_id: str, dry_run: bool) -> int:
    """Put a backup's files back over the current ones, showing what is lost (decision 9)."""
    state = _load_state(ctx, out)
    if state is None:
        return EXIT_FAILED
    try:
        backup = load_backup(ctx.data_root, backup_id)
    except BackupError as exc:
        _say(out, f"Cannot use backup {escape(backup_id)}: {_message(exc)}")
        return EXIT_FAILED
    known = _Files(ctx)
    files: list[_RestoreFile] = []
    targets: list[tuple[ClientId, Scope]] = []
    clients: set[ClientId] = set()
    failed = False
    for item in backup.manifest.files:
        try:
            current, _sha = read_config(item.path)
        except FileNotFoundError:
            _say(out, f"{_path(item.path)} no longer exists; it is not recreated.")
            failed = True
            continue
        except OSError as exc:
            _say(out, f"Cannot read {_path(item.path)}: {_message(exc)}")
            failed = True
            continue
        plan = plan_whole_file_restore(current, item, backup.originals[item.path])
        stale = _stale_after(known, state, item.path, plan.restored)
        if plan.already_restored:
            _say(out, f"{_path(item.path)} already holds the backed-up bytes.")
            files.append(_RestoreFile(item.path, current, current, stale, ()))
            continue
        _say(out)
        _say(out, f"{item.client.value} {item.scope.value} {_path(item.path)}")
        _say(out, "Putting the backed-up copy back discards every difference shown here")
        _say(out, "(current file first; environment values and credentials masked):")
        _show_diff(out, item.client, current, plan.restored)
        question = f"Put the backed-up copy of {_path(item.path)} back?"
        if dry_run:
            _say(out, f"{question} (dry run: shown as if answered yes)")
        elif not out.confirm(question):
            continue
        files.append(_RestoreFile(item.path, current, plan.restored, stale, ()))
        clients.add(item.client)
        targets.append((item.client, item.scope))
    _say(out)
    if dry_run:
        _say(out, "Dry run: nothing was written.")
        _policy_note(ctx, out)
        return EXIT_OK
    if any(f.changes for f in files):
        _before_write_notices(out, targets)
        if not out.confirm("Write these changes, discarding what is shown above?"):
            _say(out, "Nothing was written.")
            return EXIT_OK
    elif not files:
        _say(out, "Nothing was written.")
        return EXIT_FAILED if failed else EXIT_OK
    status = _apply_restore(ctx, out, files)
    if status == EXIT_OK:
        for done in files:
            if done.changes:
                _say(out, f"Put back {_path(done.path)} from backup {backup.manifest.backup_id}.")
        _after_write_notices(out, clients)
    _policy_note(ctx, out)
    return EXIT_FAILED if failed else status
