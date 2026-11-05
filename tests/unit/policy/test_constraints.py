import os
from pathlib import Path

import pytest

from mcp_security_proxy.policy.constraints import constraint_satisfied
from mcp_security_proxy.policy.model import Constraint


@pytest.mark.parametrize(
    ("value", "prefixes", "expected"),
    [
        ("/work", ["/work"], True),
        ("/work/file", ["/work"], True),
        ("/workspace/file", ["/work"], False),
        ("/Work/file", ["/work"], False),
        ("workspace/file", ["./workspace"], True),
        ("/work/workspace/file", ["./workspace"], True),
        ("./workspace/./a/../file", ["workspace"], True),
        ("a/../../etc", ["/"], False),
        ("../work/file", ["/work"], False),
        ("/../work/file", ["/work"], False),
        ("/work/../etc", ["/work"], False),
        ("/work/file", ["/other", "/work"], True),
        ("/work/file", [], False),
        ("/work/file", ["", "bad\0prefix"], False),
        ("", ["/work"], False),
        ("/work/a\0b", ["/work"], False),
        (r"folder\file", [r"folder\file"], True),
        (r"folder\file", ["folder"], False),
    ],
)
def test_posix_paths(value: str, prefixes: list[str], expected: bool) -> None:
    constraint = Constraint(argument="x", kind="path_prefix", values=prefixes)
    assert (
        constraint_satisfied(constraint, value, root=Path("/work"), windows_paths=False) is expected
    )


@pytest.mark.parametrize(
    ("value", "prefixes", "expected"),
    [
        (r"C:\work\file", ["C:/work"], True),
        (r"c:\WORK\FiLe", ["C:/work"], True),
        (r"c:/WoRk\folder/../file", [r"C:\WORK"], True),
        (r"workspace\file", ["./workspace"], True),
        (r"C:\work\workspace\file", ["./workspace"], True),
        (r"\work\file", ["C:/work"], True),
        (r"C:\workspace\file", ["C:/work"], False),
        (r"D:\work\file", ["C:/work"], False),
        (r"C:work\file", ["C:/work"], False),
        ("C:", ["C:/"], False),
        (r"a\..\..\etc", ["C:/"], False),
        (r"WoRkSpAcE/..\..\etc", ["C:/work"], False),
        (r"C:\work\workspace\..\..\etc", ["./workspace"], False),
        (r"C:\..\work\file", ["C:/work"], False),
        (r"\\server\share\work\file", [r"\\SERVER\SHARE\WORK"], True),
        ("//server/share/work/./a/../file", ["//server/share/work"], True),
        (r"\\server\other\work\file", [r"\\server\share\work"], False),
        (r"\\server\share\workspace", [r"\\server\share\work"], False),
        (r"\\server\share\work\..\etc", [r"\\server\share\work"], False),
        (r"\\?\C:\work\file", ["C:/work"], False),
        (r"\\.\C:\work\file", ["C:/work"], False),
        ("", ["C:/work"], False),
        ("C:/work/a\0b", ["C:/work"], False),
        ("C:/work/file", ["C:work", ""], False),
    ],
)
def test_windows_paths(value: str, prefixes: list[str], expected: bool) -> None:
    constraint = Constraint(argument="x", kind="path_prefix", values=prefixes)
    assert (
        constraint_satisfied(constraint, value, root=Path("C:/work"), windows_paths=True)
        is expected
    )


def test_unc_relative_values_and_prefixes() -> None:
    constraint = Constraint(argument="x", kind="path_prefix", values=["workspace"])
    assert constraint_satisfied(
        constraint, "WORKSPACE/file", root=Path("//server/share/work"), windows_paths=True
    )


@pytest.mark.parametrize("windows_paths", [True, False])
@pytest.mark.parametrize(
    ("prefix", "value", "ascii_only_difference"),
    [
        ("strasse", "straße/data.txt", False),
        ("straße", "strasse/data.txt", False),
        ("CAFÉ", "café/data.txt", False),
        ("café", "CAFÉ/data.txt", False),
        ("café", "cafe\u0301/data.txt", False),
        ("Workspace", "WORKSPACE/data.txt", True),
        ("Café", "CAFé/data.txt", True),
    ],
)
def test_paths_fold_only_ascii_in_windows_mode(
    windows_paths: bool, prefix: str, value: str, ascii_only_difference: bool
) -> None:
    constraint = Constraint(argument="x", kind="path_prefix", values=[prefix])
    root = Path("C:/work" if windows_paths else "/work")
    assert constraint_satisfied(constraint, value, root=root, windows_paths=windows_paths) is (
        windows_paths and ascii_only_difference
    )


@pytest.mark.parametrize(
    ("prefix", "value"),
    [
        ("//strasse/share/work", "//straße/share/work/data.txt"),
        ("//server/CAFÉ/work", "//server/café/work/data.txt"),
    ],
)
def test_windows_unc_anchors_do_not_fold_unicode(prefix: str, value: str) -> None:
    constraint = Constraint(argument="x", kind="path_prefix", values=[prefix])
    assert not constraint_satisfied(constraint, value, root=Path("C:/work"), windows_paths=True)


@pytest.mark.skipif(os.name != "nt", reason="Checks real Windows sibling-directory identity")
def test_windows_real_unicode_siblings_are_distinct_and_not_authorized(tmp_path: Path) -> None:
    allowed = tmp_path / "strasse"
    outside = tmp_path / "straße"
    allowed.mkdir()
    outside.mkdir()
    (allowed / "data.txt").write_text("ALLOWED", encoding="utf-8")
    (outside / "data.txt").write_text("OUTSIDE_UNICODE", encoding="utf-8")
    assert not allowed.samefile(outside)
    assert (allowed / "data.txt").read_text(encoding="utf-8") == "ALLOWED"
    assert (outside / "data.txt").read_text(encoding="utf-8") == "OUTSIDE_UNICODE"
    constraint = Constraint(argument="x", kind="path_prefix", values=["strasse"])
    assert not constraint_satisfied(
        constraint, "straße/data.txt", root=tmp_path, windows_paths=True
    )


@pytest.mark.parametrize(
    ("kind", "values", "limit", "value", "expected"),
    [
        ("allowed_values", ["safe"], None, "safe", True),
        ("allowed_values", ["safe"], None, "Safe", False),
        ("allowed_values", [], None, "safe", False),
        ("allowed_values", [""], None, "", True),
        ("denied_regex", [r"secret\d+", "private"], None, "a secret12 file", False),
        ("denied_regex", [r"secret\d+", "private"], None, "a public file", True),
        ("denied_regex", ["secret"], None, "SECRET", True),
        ("denied_regex", [], None, "anything", True),
        ("denied_regex", ["secret"], None, "a" * 10_000 + "secret", True),
        ("denied_regex", ["secret"], None, "a" * 9_994 + "secret", False),
        ("max_length", None, 3, "abc", True),
        ("max_length", None, 3, "abcd", False),
        ("max_length", None, 1, "é", True),
        ("max_length", None, 1, "", True),
    ],
)
def test_string_constraints(
    kind: str, values: list[str] | None, limit: int | None, value: str, expected: bool
) -> None:
    constraint = Constraint.model_validate(
        {"argument": "x", "kind": kind, "values": values, "limit": limit}
    )
    assert (
        constraint_satisfied(constraint, value, root=Path("/work"), windows_paths=False) is expected
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("alice@example.org", True),
        ("Alice <alice@TEAM.EXAMPLE.ORG.>", True),
        ("https://example.org/path", True),
        ("https://SUB.EXAMPLE.ORG.:443/path", True),
        ("alice@example.org, https://team.example.org/a", True),
        ("Visit (https://example.org/page).", True),
        ("mailto:alice@example.org", True),
        ("ftp://example.org/file", True),
        ("https://example.org.evil.test", False),
        ("alice@fakeexample.org", False),
        ("https://example.org@evil.test", False),
        ("https://evil.test@example.org", True),
        ("alice@example.org and bob@evil.test", False),
        ("https://example.org https://evil.test", False),
        ("https://[malformed", False),
        ("example.org", False),
        ("", False),
        ("no destination", False),
    ],
)
def test_domain_allowlist(value: str, expected: bool) -> None:
    constraint = Constraint(argument="x", kind="domain_allowlist", values=["EXAMPLE.ORG."])
    assert (
        constraint_satisfied(constraint, value, root=Path("/work"), windows_paths=False) is expected
    )


@pytest.mark.parametrize("value", [None, 1, True, ["safe"], {"path": "safe"}])
@pytest.mark.parametrize(
    "constraint",
    [
        Constraint(argument="x", kind="path_prefix", values=["/work"]),
        Constraint(argument="x", kind="allowed_values", values=["safe"]),
        Constraint(argument="x", kind="denied_regex", values=[]),
        Constraint(argument="x", kind="domain_allowlist", values=["example.org"]),
        Constraint(argument="x", kind="max_length", limit=10),
    ],
)
def test_all_constraints_fail_closed_for_wrong_types(constraint: Constraint, value: object) -> None:
    assert not constraint_satisfied(constraint, value, root=Path("/work"), windows_paths=False)
