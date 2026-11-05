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
        ("Visit (https://example.org/page).", False),
        ("mailto:alice@example.org", True),
        ("ftp://example.org/file", False),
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


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("mailto:safe@example.org?bcc=evil%40attacker.com", False),
        ("user@[127.0.0.1] safe@example.org", False),
        (r"https://attacker.com\@example.org", False),
        ("mailto:safe@example.org?to=evil%40attacker.com", False),
        ("mailto:safe@example.org?cc=evil%40attacker.com", False),
        ("mailto:evil%40attacker.com,safe@example.org", False),
        ("mailto:safe@example.org?bcc=safe%40example.org&bcc=evil%40attacker.com", False),
        ("mailto:safe@example.org?reply-to=other%40example.org", False),
        ("mailto:safe@example.org?subject=Contact%20evil%40attacker.com", False),
        ("mailto:safe@example.org?x-url=https%3A%2F%2Fattacker.com", False),
        ("safe@example.org; mailto:evil%40attacker.com", False),
        ("mailto:safe@example.org?bcc=evil%2540attacker.com", False),
        ("mailto:safe@example.org?bcc=evil%40attacker.com%ZZ", False),
        ("mailto:safe@example.org?bcc=evil%FF%40attacker.com", False),
        ("mailto:safe@example.org?subject=hello%0D%0ABcc%3Aevil%40attacker.com", False),
        ("mailto:safe@example.org?bcc=safe%40example.org%5Cevil", False),
        ("mailto:safe@example.org?bcc=", False),
        ("mailto:safe@example.org?bcc", False),
        ("mailto:safe@example.org?subject=hello&", False),
        ("mailto:safe@example.org?bcc=safe%40example.org&cc=evil%40attacker.com", False),
        ("mailto:safe@example.org#ignored", False),
        ("mailto://safe@example.org", False),
        ("mailto:?subject=hello", False),
        ("mailto:", False),
        ("user@[IPv6:::1] safe@example.org", False),
        ("user@127.0.0.1 safe@example.org", False),
        ("https://127.0.0.1 safe@example.org", False),
        ("https://[::1] safe@example.org", False),
        ("https://[example.org] safe@example.org", False),
        ("safe%40example.org safe@example.org", False),
        ("https://example.org/%41", False),
        ("mailto:safe@example.org?subject=hello safe%40example.org", False),
        (r"safe\name@example.org", False),
        ("javascript:safe@example.org", False),
        ("ftp://example.org/file", False),
        ("https:example.org", False),
        ("https:///example.org", False),
        ("https://example.org:bad", False),
        ("https://example.org:65536", False),
        ("https://example.org:", False),
        ("https://@example.org", False),
        ("https://evil@attacker.com@example.org", False),
        ("http://example.org@attacker.com", False),
        ("safe@", False),
        ("@example.org", False),
        ("safe@.example.org", False),
        ("safe@example..org", False),
        ("safe@example.org..", False),
        ("safe@-sub.example.org", False),
        ("https://example..org", False),
        ("safe@example.org extra@", False),
        ("safe@example.org https://", False),
        ("safe@example.org https://[malformed", False),
        ("safe@example.org not-a-destination", False),
        ("evil@attacker.com <safe@example.org>", False),
        ("Name <safe@example.org> <evil@attacker.com>", False),
        ("Name <safe@example.org", False),
        ("Name <>", False),
        ("safe@example.org\0", False),
        ("https://example.org/path\0", False),
        ("https://example.org/path\x7f", False),
        ("bad@@example.org safe@example.org", False),
        ("mailto:user%40%5B127.0.0.1%5D safe@example.org", False),
        ("mailto:safe@example.org?to=user%40%5BIPv6%3A%3A%3A1%5D", False),
        ("mailto:safe%40example.org", True),
        ("MAILTO:safe@example.org?BCC=other%40SUB.EXAMPLE.ORG.", True),
        ("mailto:?to=safe%40example.org&cc=other%40example.org&bcc=third%40example.org", True),
        ("mailto:safe@example.org?to=second%40example.org&to=third%40example.org", True),
        ("mailto:safe%40example.org%2Cother%40example.org", True),
        ("mailto:safe@example.org?bcc=one%40example.org%2Ctwo%40example.org", True),
        ("mailto:safe@example.org?%62%63%63=other%40example.org", True),
        ("mailto:safe@example.org?subject=Hello+world&body=Plain%20text", True),
        ("safe@example.org,other@example.org;third@sub.example.org", True),
        ('"Alice Example" <safe@example.org>; Bob <other@EXAMPLE.ORG.>', True),
        ("https://EXAMPLE.ORG.:443/path?query=value", True),
        ("https://evil.test@example.org", True),
        ("https://example.org/path@attacker.com", True),
        ("https://é.example.org", True),
    ],
)
def test_supported_destination_grammar(value: str, expected: bool) -> None:
    constraint = Constraint(argument="x", kind="domain_allowlist", values=["example.org"])
    assert (
        constraint_satisfied(constraint, value, root=Path("/work"), windows_paths=False) is expected
    )


@pytest.mark.parametrize(
    ("allowlist", "value", "expected"),
    [
        (["BÜCHER.EXAMPLE."], "safe@xn--bcher-kva.example", True),
        (["xn--bcher-kva.example"], "safe@BÜCHER.EXAMPLE.", True),
        (["bücher.example"], "https://sub.xn--bcher-kva.example:443", True),
        (["XN--BCHER-KVA.EXAMPLE."], "mailto:safe%40b%C3%BCcher.example", True),
        (["bücher.example"], "https://bücher.example.attacker.com", False),
        (["bücher.example"], "https://fakebücher.example", False),
        (["example.org.."], "safe@example.org", False),
        ([".example.org"], "safe@example.org", False),
        (["example..org"], "safe@example.org", False),
        (["example.org", ""], "safe@example.org", False),
        (["example.org", "\ud800.example"], "safe@example.org", False),
        (["example.org"], "safe@\ud800.example.org", False),
        (["a" * 64 + ".example.org"], "safe@example.org", False),
        (["127.0.0.1"], "safe@127.0.0.1", False),
        (["127.0.0.1"], "https://127.0.0.1", False),
        (["[::1]"], "https://[::1]", False),
        (["example.org"], "https://sub_example.example.org", False),
        ([], "safe@example.org", False),
    ],
)
def test_destination_and_allowlist_hosts_share_idna_validation(
    allowlist: list[str], value: str, expected: bool
) -> None:
    constraint = Constraint(argument="x", kind="domain_allowlist", values=allowlist)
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
