"""Backups of client configuration files and the restore planner (ADR-0016 decisions 8 and 9).

A backup is a directory ``<root>/backups/<backup id>/`` holding the original bytes of each file
as ``0.bin``, ``1.bin`` ... and a ``manifest.json`` (``BackupManifest``) written last, so a
directory without a manifest is an incomplete backup. Stored names are digits and ``.bin`` only,
so a manifest cannot point a restore outside its directory. Backups hold environment values and
are user-only on POSIX (``privatefs``).

``root`` is always passed in (the CLI passes the ``clients`` directory under the user data
directory); nothing here reads the environment.

The restore planner is pure: it compares bytes and digests and returns what restore would do
(Phase 5 plan §4.9); writing is the caller's job, under the run lock.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import stat
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import ValidationError

from mcp_security_proxy.clients.model import (
    BACKUP_ID_PATTERN,
    BackupFile,
    BackupManifest,
    ClientId,
    ProtectedRecord,
    Scope,
    sha256_hex,
)
from mcp_security_proxy.clients.privatefs import (
    PrivateFileError,
    atomic_write_private,
    check_private_dir,
    ensure_private_dir,
    read_private,
)

__all__ = [
    "BACKUPS_DIR",
    "MANIFEST_NAME",
    "MAX_MANIFEST_BYTES",
    "Backup",
    "BackupError",
    "BackupListing",
    "BackupSource",
    "RestoreAction",
    "RestorePlan",
    "WholeFilePlan",
    "backup_dir",
    "create_backup",
    "format_posix_mode",
    "list_backups",
    "load_backup",
    "new_backup_id",
    "plan_restore",
    "plan_whole_file_restore",
]

BACKUPS_DIR = "backups"
MANIFEST_NAME = "manifest.json"
MAX_MANIFEST_BYTES = 1024 * 1024
_ID_ATTEMPTS = 5


class BackupError(Exception):
    """A backup is missing, incomplete or fails verification. Fixed messages, no file content."""


@dataclass(frozen=True)
class BackupSource:
    """One file to back up: its original bytes and the digest of the bytes about to replace it.

    ``posix_mode`` is the file's ``st_mode`` (only the permission bits are kept); it is recorded
    as ``None`` on Windows.
    """

    client: ClientId
    scope: Scope
    path: Path
    original: bytes = field(repr=False)
    sha256_after: str
    servers: tuple[str, ...] = ()
    posix_mode: int | None = None


@dataclass(frozen=True)
class Backup:
    """A loaded, verified backup. ``originals`` maps each file's path to its stored bytes."""

    manifest: BackupManifest
    directory: Path
    originals: Mapping[Path, bytes] = field(repr=False)

    def file(self, path: Path) -> BackupFile:
        for item in self.manifest.files:
            if item.path == path:
                return item
        raise KeyError("file is not in this backup")


@dataclass(frozen=True)
class BackupListing:
    """One directory under ``backups/``: its manifest, or a fixed problem code."""

    backup_id: str
    manifest: BackupManifest | None
    problem: str | None = None


def backup_dir(root: Path, backup_id: str) -> Path:
    """The directory of ``backup_id``. Raises ``BackupError`` for a malformed ID."""
    if BACKUP_ID_PATTERN.fullmatch(backup_id) is None:
        raise BackupError("invalid backup ID")
    return root / BACKUPS_DIR / backup_id


def new_backup_id(now: datetime | None = None) -> str:
    """``<UTC timestamp>-<16 random hex digits>``, matching ``BACKUP_ID_PATTERN``."""
    moment = datetime.now(UTC) if now is None else now
    if moment.tzinfo is None:
        raise ValueError("backup time must be timezone-aware")
    moment = moment.astimezone(UTC)
    return f"{moment:%Y%m%dT%H%M%SZ}-{secrets.token_hex(8)}"


def format_posix_mode(st_mode: int) -> str:
    """The permission bits of ``st_mode`` as the manifest stores them, e.g. ``"0o600"``."""
    return f"0o{stat.S_IMODE(st_mode):03o}"


def _recorded_mode(st_mode: int | None) -> str | None:
    if st_mode is None or sys.platform == "win32":
        return None
    return format_posix_mode(st_mode)


def _manifest_bytes(manifest: BackupManifest) -> bytes:
    return manifest.model_dump_json(indent=2).encode("utf-8") + b"\n"


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _parse_manifest(data: bytes) -> BackupManifest:
    try:
        parsed = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, ValueError):
        raise BackupError("manifest is not valid JSON") from None
    try:
        manifest = BackupManifest.model_validate(parsed)
    except ValidationError as exc:
        locations = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise BackupError(f"manifest is invalid: {', '.join(locations) or 'root'}") from None
    paths = [item.path for item in manifest.files]
    if len(set(paths)) != len(paths):
        raise BackupError("manifest lists a file twice")
    return manifest


def _stored_path(directory: Path, stored_as: str) -> Path:
    # ``BackupFile`` already restricts ``stored_as`` to ``<digits>.bin``; this is a second,
    # independent check that the name stays a direct child of the backup directory.
    candidate = directory / stored_as
    if candidate.parent != directory or Path(stored_as).name != stored_as:
        raise BackupError("manifest points outside the backup directory")
    return candidate


def create_backup(
    root: Path,
    sources: Sequence[BackupSource],
    *,
    tool_version: str,
    now: datetime | None = None,
) -> BackupManifest:
    """Store ``sources`` as a new backup under ``root`` and return its manifest.

    The stored files are written first and ``manifest.json`` last. On failure the partial
    backup directory is removed and the error propagates.
    """
    if not sources:
        raise ValueError("a backup needs at least one file")
    paths = [source.path for source in sources]
    if len(set(paths)) != len(paths):
        raise ValueError("a backup cannot store the same file twice")
    moment = datetime.now(UTC) if now is None else now
    backups = ensure_private_dir(ensure_private_dir(root) / BACKUPS_DIR)
    directory, backup_id = _new_directory(backups, moment)
    try:
        files: list[BackupFile] = []
        for index, source in enumerate(sources):
            stored_as = f"{index}.bin"
            atomic_write_private(directory / stored_as, source.original)
            files.append(
                BackupFile(
                    client=source.client,
                    scope=source.scope,
                    path=source.path,
                    stored_as=stored_as,
                    size=len(source.original),
                    sha256_before=sha256_hex(source.original),
                    sha256_after=source.sha256_after,
                    posix_mode=_recorded_mode(source.posix_mode),
                    servers=source.servers,
                )
            )
        manifest = BackupManifest(
            backup_id=backup_id,
            created_at=moment,
            tool_version=tool_version,
            files=tuple(files),
        )
        atomic_write_private(directory / MANIFEST_NAME, _manifest_bytes(manifest))
    except BaseException:
        with contextlib.suppress(OSError):
            shutil.rmtree(directory)
        raise
    return manifest


def _new_directory(backups: Path, moment: datetime) -> tuple[Path, str]:
    for _ in range(_ID_ATTEMPTS):
        backup_id = new_backup_id(moment)
        directory = backups / backup_id
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            continue
        return ensure_private_dir(directory), backup_id
    raise BackupError("could not allocate a backup ID")


def load_backup(root: Path, backup_id: str) -> Backup:
    """Load ``backup_id`` and verify it: manifest, stored names, sizes and ``sha256_before``.

    Raises ``BackupError`` for any problem, including a missing backup.
    """
    directory = backup_dir(root, backup_id)
    try:
        check_private_dir(directory)
        manifest = _parse_manifest(read_private(directory / MANIFEST_NAME, MAX_MANIFEST_BYTES))
    except FileNotFoundError:
        raise BackupError("backup not found or incomplete") from None
    except PrivateFileError as exc:
        raise BackupError(f"backup is not private: {exc}") from None
    if manifest.backup_id != backup_id:
        raise BackupError("manifest belongs to another backup")
    originals: dict[Path, bytes] = {}
    for item in manifest.files:
        stored = _stored_path(directory, item.stored_as)
        try:
            data = read_private(stored)
        except FileNotFoundError:
            raise BackupError("a stored file is missing") from None
        except PrivateFileError as exc:
            raise BackupError(f"a stored file is not private: {exc}") from None
        if len(data) != item.size or sha256_hex(data) != item.sha256_before:
            raise BackupError("a stored file does not match its manifest")
        originals[item.path] = data
    return Backup(manifest=manifest, directory=directory, originals=originals)


def list_backups(root: Path) -> tuple[BackupListing, ...]:
    """Every backup directory under ``root``, oldest first, with its manifest when it parses.

    Only manifests are checked here; ``load_backup`` verifies the stored bytes. Entries whose
    names are not backup IDs (temporary files, stray files) are ignored.
    """
    backups = root / BACKUPS_DIR
    try:
        names = sorted(os.listdir(backups))
    except FileNotFoundError:
        return ()
    listings: list[BackupListing] = []
    for name in names:
        if BACKUP_ID_PATTERN.fullmatch(name) is None:
            continue
        directory = backups / name
        try:
            check_private_dir(directory)
            manifest = _parse_manifest(read_private(directory / MANIFEST_NAME, MAX_MANIFEST_BYTES))
        except FileNotFoundError:
            listings.append(BackupListing(name, None, "incomplete"))
            continue
        except PrivateFileError:
            listings.append(BackupListing(name, None, "not_private"))
            continue
        except BackupError:
            listings.append(BackupListing(name, None, "invalid_manifest"))
            continue
        if manifest.backup_id != name:
            listings.append(BackupListing(name, None, "invalid_manifest"))
            continue
        listings.append(BackupListing(name, manifest))
    return tuple(listings)


# ---------------------------------------------------------------------- restore planning


class RestoreAction(StrEnum):
    """What restore would do with one file (Phase 5 plan §4.9)."""

    # The file is exactly what protect wrote: put the backup bytes back (byte-identical).
    WHOLE_FILE = "whole-file"
    # The file changed elsewhere, but every wrapped entry is still what protect wrote:
    # restore those entries only, show the diff and ask.
    ENTRIES = "entries"
    # A wrapped entry was edited or removed, or no state record describes a changed file:
    # refuse unless ``--force``, and still ask.
    REFUSE_UNLESS_FORCE = "refuse-unless-force"
    # The file already has its original bytes: nothing to do (restore is idempotent).
    ALREADY_RESTORED = "already-restored"
    # The file no longer exists.
    FILE_MISSING = "file-missing"


@dataclass(frozen=True)
class RestorePlan:
    """The planner's verdict for one file.

    ``unchanged`` holds the records whose wrapped entry still matches ``wrapped_digest``;
    ``edited`` those whose entry differs or is gone. Both are empty unless the file changed
    since protect wrote it.
    """

    action: RestoreAction
    backup_file: BackupFile
    current_sha256: str | None
    unchanged: tuple[ProtectedRecord, ...] = ()
    edited: tuple[ProtectedRecord, ...] = ()


@dataclass(frozen=True)
class WholeFilePlan:
    """``restore --backup <id> --whole-file``: put ``restored`` back over ``current``.

    ``lost`` is what the write would discard: the current bytes, or ``None`` when the file is
    missing or already identical to the backup (then nothing is lost).
    """

    backup_file: BackupFile
    restored: bytes = field(repr=False)
    current_sha256: str | None
    lost: bytes | None = field(repr=False)

    @property
    def already_restored(self) -> bool:
        return self.current_sha256 == self.backup_file.sha256_before


def _matching(records: Iterable[ProtectedRecord], path: Path) -> tuple[ProtectedRecord, ...]:
    selected = tuple(records)
    if any(record.path != path for record in selected):
        raise ValueError("a state record belongs to another file")
    return selected


def plan_restore(
    current: bytes | None,
    backup_file: BackupFile,
    records: Iterable[ProtectedRecord],
    entry_digest_of: Callable[[ProtectedRecord], str | None],
) -> RestorePlan:
    """Decide how to restore one file. Pure: reads and writes nothing.

    ``current`` is the file's bytes now (``None`` if it is missing). ``records`` are the state
    records for this file. ``entry_digest_of(record)`` returns the ``entry_digest`` of the entry
    at ``record.locator`` in ``current``, or ``None`` if that entry is gone; it is called only
    when the file changed since protect wrote it.
    """
    selected = _matching(records, backup_file.path)
    if current is None:
        return RestorePlan(RestoreAction.FILE_MISSING, backup_file, None)
    digest = sha256_hex(current)
    if digest == backup_file.sha256_before:
        return RestorePlan(RestoreAction.ALREADY_RESTORED, backup_file, digest)
    if digest == backup_file.sha256_after:
        return RestorePlan(RestoreAction.WHOLE_FILE, backup_file, digest)
    unchanged: list[ProtectedRecord] = []
    edited: list[ProtectedRecord] = []
    for record in selected:
        if entry_digest_of(record) == record.wrapped_digest:
            unchanged.append(record)
        else:
            edited.append(record)
    # With no record at all there is nothing to verify the change against: refuse too (ADR-0016
    # decision 9 rebuilds such an entry from the arguments after ``--``).
    refuse = bool(edited) or not unchanged
    action = RestoreAction.REFUSE_UNLESS_FORCE if refuse else RestoreAction.ENTRIES
    return RestorePlan(action, backup_file, digest, tuple(unchanged), tuple(edited))


def plan_whole_file_restore(
    current: bytes | None, backup_file: BackupFile, original: bytes
) -> WholeFilePlan:
    """Plan ``--backup <id> --whole-file``: the original bytes and what writing them loses.

    ``original`` must be the verified stored bytes (``Backup.originals``).
    """
    if sha256_hex(original) != backup_file.sha256_before:
        raise ValueError("original bytes do not match the backup")
    if current is None:
        return WholeFilePlan(backup_file, original, None, None)
    digest = sha256_hex(current)
    lost = None if digest == backup_file.sha256_before else current
    return WholeFilePlan(backup_file, original, digest, lost)
