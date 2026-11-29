"""Tests of the onboarding contract (ADR-0016) and of the fakes built on it."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from clients_fakes import FakeAdapter, FakePrompter, fake_config, fake_location
from pydantic import ValidationError

from mcp_security_proxy.clients.model import (
    BackupFile,
    BackupManifest,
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
    entry_digest,
    fingerprint,
    sha256_hex,
    wrapped_invocation,
)

DIGEST = "0" * 64
BACKUP_ID = "20261129T101500Z-3f9c2a1b"


def _stdio_entry(path: Path, **overrides: object) -> ServerEntry:
    values: dict[str, object] = {
        "client": ClientId.CODEX,
        "scope": Scope.USER,
        "path": path,
        "locator": ("mcp_servers", "github"),
        "name": "github",
        "transport": Transport.STDIO,
        "command": "npx",
        "args": ("-y", "server-github"),
        "state": EntryState.UNPROTECTED,
        "fingerprint": fingerprint("npx", ["-y", "server-github"]),
    }
    values.update(overrides)
    return ServerEntry(**values)  # type: ignore[arg-type]


# --- locations ---------------------------------------------------------------------------


def test_location_requires_an_absolute_path() -> None:
    with pytest.raises(ValidationError):
        ConfigLocation(client=ClientId.CODEX, scope=Scope.USER, path=Path("rel"), writable=True)


@pytest.mark.parametrize("scope", [Scope.SYSTEM, Scope.MANAGED, Scope.PLUGIN])
def test_read_only_scopes_are_never_writable(tmp_path: Path, scope: Scope) -> None:
    with pytest.raises(ValidationError, match="never writable"):
        ConfigLocation(client=ClientId.GEMINI, scope=scope, path=tmp_path / "s", writable=True)
    ConfigLocation(client=ClientId.GEMINI, scope=scope, path=tmp_path / "s", writable=False)


@pytest.mark.parametrize("scope", [Scope.PROJECT, Scope.LOCAL])
def test_project_scopes_need_a_project_root(tmp_path: Path, scope: Scope) -> None:
    with pytest.raises(ValidationError, match="project_root"):
        ConfigLocation(client=ClientId.CLAUDE_CODE, scope=scope, path=tmp_path, writable=True)


# --- entries -----------------------------------------------------------------------------


def test_fingerprint_is_order_and_boundary_sensitive() -> None:
    assert fingerprint("a", ["b c"]) != fingerprint("a", ["b", "c"])
    assert fingerprint("a b", []) != fingerprint("a", ["b"])
    assert fingerprint("npx", ["-y"]) == fingerprint("npx", ("-y",))


def test_entry_rejects_secret_bearing_settings(tmp_path: Path) -> None:
    for key in ("env", "env_vars", "headers", "url", "httpUrl"):
        with pytest.raises(ValidationError, match="SETTING_KEYS"):
            _stdio_entry(tmp_path / "c", settings={key: "x"})
    assert _stdio_entry(tmp_path / "c", settings={"cwd": "/srv", "trust": False}).settings


def test_entry_fingerprint_must_match(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="fingerprint"):
        _stdio_entry(tmp_path / "c", fingerprint=fingerprint("other", []))
    with pytest.raises(ValidationError, match="command"):
        _stdio_entry(tmp_path / "c", command=None, fingerprint=None)


def test_remote_entries_are_not_supported(tmp_path: Path) -> None:
    remote = {"transport": Transport.REMOTE, "command": None, "args": (), "fingerprint": None}
    with pytest.raises(ValidationError):
        _stdio_entry(tmp_path / "c", **remote)
    entry = _stdio_entry(
        tmp_path / "c", **remote, state=EntryState.NOT_SUPPORTED, reason=EntryReason.REMOTE
    )
    assert entry.state is EntryState.NOT_SUPPORTED


def test_reason_and_state_agree(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="needs a reason"):
        _stdio_entry(tmp_path / "c", state=EntryState.NOT_SUPPORTED)
    with pytest.raises(ValidationError, match="implies"):
        _stdio_entry(tmp_path / "c", reason=EntryReason.PLUGIN)
    merged = _stdio_entry(
        tmp_path / "c", state=EntryState.NOT_SUPPORTED, reason=EntryReason.MERGED_LAYERS
    )
    assert merged.reason is EntryReason.MERGED_LAYERS
    shadowed = _stdio_entry(tmp_path / "c", effective=False, reason=EntryReason.SHADOWED)
    assert shadowed.state is EntryState.UNPROTECTED


def test_entries_are_immutable(tmp_path: Path) -> None:
    entry = _stdio_entry(tmp_path / "c")
    with pytest.raises(ValidationError):
        entry.command = "evil"  # type: ignore[misc]


# --- documents ---------------------------------------------------------------------------


def test_document_repr_hides_raw_bytes_and_tree(tmp_path: Path) -> None:
    raw = b'{"mcpServers": {"x": {"env": {"TOKEN": "s3cret"}}}}'
    document = ConfigDocument(
        location=fake_location(tmp_path),
        sha256=sha256_hex(raw),
        entries=(),
        raw=raw,
        data={"TOKEN": "s3cret"},
    )
    assert "s3cret" not in repr(document)
    assert "s3cret" not in str(document)


def test_document_checks_its_digest_and_problem(tmp_path: Path) -> None:
    location = fake_location(tmp_path)
    with pytest.raises(ValueError, match="sha256"):
        ConfigDocument(location=location, sha256=DIGEST, entries=(), raw=b"x")
    with pytest.raises(ValueError, match="problem"):
        ConfigDocument(
            location=location, sha256=sha256_hex(b""), entries=(), problem=EntryReason.REMOTE
        )
    stuck = ConfigDocument(
        location=location,
        sha256=sha256_hex(b""),
        entries=(),
        problem=EntryReason.NOT_ROUND_TRIPPABLE,
    )
    assert not stuck.writable


# --- wrapping ----------------------------------------------------------------------------


def test_wrapped_invocation_with_and_without_policy(tmp_path: Path) -> None:
    project = WrapSpec(proxy_command="mcp-security-proxy", server_id="github")
    assert wrapped_invocation(project, "npx", ["-y", "--", "x y"]) == (
        "mcp-security-proxy",
        ("run", "--server-id", "github", "--", "npx", "-y", "--", "x y"),
    )
    policy = tmp_path / "policy.toml"
    user = WrapSpec(proxy_command=str(tmp_path / "bin" / "p"), server_id="gh", policy=policy)
    _, args = wrapped_invocation(user, "cmd", ["/c", "npx"])
    assert args == ("run", "--server-id", "gh", "--policy", str(policy), "--", "cmd", "/c", "npx")
    assert "--mode" not in args


def test_wrap_spec_validates_id_and_policy() -> None:
    with pytest.raises(ValidationError):
        WrapSpec(proxy_command="p", server_id="bad id")
    with pytest.raises(ValidationError):
        WrapSpec(proxy_command="p", server_id="ok", policy=Path("relative.toml"))


# --- records -----------------------------------------------------------------------------


def test_protected_record_round_trips_as_json(tmp_path: Path) -> None:
    original = {"command": "npx", "args": ["-y"], "env": {"TOKEN": "t"}}
    record = ProtectedRecord(
        server_id="github",
        client=ClientId.CODEX,
        scope=Scope.USER,
        path=tmp_path / "config.toml",
        locator=("mcp_servers", "github"),
        name="github",
        original_entry=original,
        wrapped_digest=entry_digest(original),
        backup_id=BACKUP_ID,
        created_at=datetime(2026, 11, 29, tzinfo=UTC),
    )
    state = ProtectedState(records=(record,))
    assert ProtectedState.model_validate_json(state.model_dump_json()) == state
    assert list(record.original_entry) == ["command", "args", "env"]


def test_records_reject_naive_times_and_bad_backup_ids(tmp_path: Path) -> None:
    values: dict[str, object] = {
        "server_id": "s",
        "client": ClientId.GEMINI,
        "scope": Scope.USER,
        "path": tmp_path / "settings.json",
        "locator": ("mcpServers", "s"),
        "name": "s",
        "original_entry": {},
        "wrapped_digest": DIGEST,
        "backup_id": BACKUP_ID,
        "created_at": datetime(2026, 11, 29),
    }
    with pytest.raises(ValidationError):
        ProtectedRecord(**values)  # type: ignore[arg-type]
    values["created_at"] = datetime(2026, 11, 29, tzinfo=UTC)
    for bad in ("../x", "20261129T101500Z-3F9C", "20261129T101500Z-3f9c2a1b/.."):
        with pytest.raises(ValidationError, match="backup ID"):
            ProtectedRecord(**{**values, "backup_id": bad})  # type: ignore[arg-type]


def test_entry_digest_ignores_key_order() -> None:
    assert entry_digest({"a": 1, "b": [2]}) == entry_digest({"b": [2], "a": 1})
    assert entry_digest({"a": 1}) != entry_digest({"a": "1"})


@pytest.mark.parametrize("stored_as", ["../0.bin", "0.bin/..", "a.bin", "0.txt", "/0.bin"])
def test_backup_file_name_cannot_escape_its_directory(tmp_path: Path, stored_as: str) -> None:
    with pytest.raises(ValidationError, match="stored_as"):
        BackupFile(
            client=ClientId.CODEX,
            scope=Scope.USER,
            path=tmp_path / "c",
            stored_as=stored_as,
            size=0,
            sha256_before=DIGEST,
            sha256_after=DIGEST,
        )


def test_manifest_needs_unique_files(tmp_path: Path) -> None:
    item = BackupFile(
        client=ClientId.CODEX,
        scope=Scope.USER,
        path=tmp_path / "c",
        stored_as="0.bin",
        size=3,
        sha256_before=DIGEST,
        sha256_after=DIGEST,
        posix_mode="0o600",
        servers=("github",),
    )
    when = datetime(2026, 11, 29, tzinfo=UTC)
    with pytest.raises(ValidationError, match="unique"):
        BackupManifest(backup_id=BACKUP_ID, created_at=when, tool_version="0", files=(item, item))
    manifest = BackupManifest(backup_id=BACKUP_ID, created_at=when, tool_version="0", files=(item,))
    assert BackupManifest.model_validate_json(manifest.model_dump_json()) == manifest


# --- fakes -------------------------------------------------------------------------------


def test_fake_adapter_wraps_and_unwraps_to_the_same_bytes(tmp_path: Path) -> None:
    location = fake_location(tmp_path)
    original = {"command": "npx", "args": ["-y", "gh"], "env": {"TOKEN": "t"}}
    adapter: ClientAdapter = FakeAdapter(
        configured=[location],
        files={location.path: fake_config({"github": original, "web": {"url": "https://x"}})},
    )
    assert adapter.locations({"HOME": str(tmp_path)}, None) == [location]
    document = adapter.read(location)
    github, web = document.entries
    assert github.env_names == ("TOKEN",)
    assert web.reason is EntryReason.REMOTE

    spec = WrapSpec(proxy_command="mcp-security-proxy", server_id="github")
    wrapped = adapter.wrap(document, github, spec)
    rewrapped = FakeAdapter(configured=[location], files={location.path: wrapped})
    (entry, _) = rewrapped.read(location).entries
    assert entry.state is EntryState.WRAPPED_UNMANAGED

    record = ProtectedRecord(
        server_id="github",
        client=ClientId.CLAUDE_CODE,
        scope=Scope.USER,
        path=location.path,
        locator=github.locator,
        name="github",
        original_entry=original,
        wrapped_digest=DIGEST,
        backup_id=BACKUP_ID,
        created_at=datetime(2026, 11, 29, tzinfo=UTC),
    )
    restored = rewrapped.unwrap(rewrapped.read(location), record)
    assert restored == fake_config({"github": original, "web": {"url": "https://x"}})


def test_fake_adapter_marks_unparseable_and_missing_files(tmp_path: Path) -> None:
    location = fake_location(tmp_path)
    adapter = FakeAdapter(configured=[location], files={location.path: b"{not json"})
    assert adapter.read(location).problem is EntryReason.UNPARSEABLE
    with pytest.raises(FileNotFoundError):
        FakeAdapter().read(location)


def test_fake_prompter_fails_on_unscripted_questions() -> None:
    prompter: Prompter = FakePrompter.scripted([True])
    assert prompter.confirm("protect github?") is True
    with pytest.raises(AssertionError, match="unexpected question"):
        prompter.confirm("again?")


def test_client_ids_are_stable() -> None:
    assert [c.value for c in ClientId] == ["claude-code", "claude-desktop", "codex", "gemini"]
