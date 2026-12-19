"""Outgoing secret-value taint: ledger, detectors and the pipeline wiring (ADR-0022)."""

import asyncio
import base64
import json

import pytest
from fakes import FakeIdentityStore, FakePolicy, make_call, make_ctx, make_decision, make_result

from mcp_security_proxy.core import DecisionContext, DefenseMode, ImpactClass, ToolResult, Verdict
from mcp_security_proxy.intent.taint import (
    DEFAULT_CAPACITY,
    MAX_CAPACITY,
    SecretLedger,
    candidates,
)
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.loader import PolicyError, parse_policy
from mcp_security_proxy.telemetry import MemoryEventSink

GITHUB = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
ENTROPY = "Zq8Xv2Lm9Pw4Rt7Yb3Nc6Hd1Fk5Jg0Sa"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
ASSIGNED = "password = hunter2hunter2"


def _result(*texts: str) -> ToolResult:
    return make_result(make_call(), *texts)


def _kinds(text: str) -> set[str]:
    return {kind for kind, _ in candidates(text)}


# ------------------------------------------------------------------------------ detectors


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"token {GITHUB} end", "credential"),
        (f"key {AWS}", "credential"),
        (f"jwt {JWT}", "credential"),
        (
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
            "-----END PRIVATE KEY-----",
            "credential",
        ),
        (ASSIGNED, "assignment"),
        (f"blob {ENTROPY}", "high_entropy"),
    ],
)
def test_detectors_find_secret_shapes(text: str, kind: str) -> None:
    assert kind in _kinds(text)


@pytest.mark.parametrize(
    "text",
    [
        "commit 3f786850e387550fdab836ed7e6dc881de23001b merged",
        "id 123e4567-e89b-12d3-a456-426614174000 here",
        "https://github.com/OrgName/Repo-v2/issues/1234/comments/9876543210",
        "The quick brown fox jumps over the lazy dog many times today and tomorrow.",
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "password: short",
        "/home/user/Projects/MyApp2/src/components/Header/index.tsx",
        "C:/Users/someone/workspaces/mcp-security-proxy/nep09-w3/src/mcp_security_proxy/x.py",
    ],
)
def test_controls_never_match(text: str) -> None:
    assert _kinds(text) == set()


SLASH_SECRETS = [
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # AWS's documented example secret key
    "Xk9mP2vQrT7y/ZbN4wLcHd8F/gJ3sAeUq5Rz",
    "dGhpcyBpcyBhIHNlY3JldA7/Zm9vYmFyQmF6/cXV4MTIzNDU2",
]


@pytest.mark.parametrize("secret", SLASH_SECRETS)
def test_slash_containing_base64_secrets_are_detected_and_echo(secret: str) -> None:
    assert "high_entropy" in _kinds(f"aws_secret {secret} end")
    ledger = SecretLedger()
    ledger.record(_result(f"aws_secret {secret} end"))
    assert ledger.echo({"body": f"leak {secret}"}) is not None


# ------------------------------------------------------------------------------ ledger


def test_capacity_bounds() -> None:
    assert DEFAULT_CAPACITY == 4096
    assert MAX_CAPACITY == 16384
    for bad in (0, -1, MAX_CAPACITY + 1, True):
        with pytest.raises(ValueError, match="taint capacity"):
            SecretLedger(bad)


def test_recorded_value_echoes_and_unseen_does_not() -> None:
    ledger = SecretLedger()
    ledger.record(_result(f"here is {GITHUB}"))
    echo = ledger.echo({"body": f"posting {GITHUB} now"})
    assert echo is not None
    assert echo.kind == "credential"
    assert not echo.ledger_full
    assert ledger.echo({"body": f"posting {AWS}"}) is None


def test_argument_only_secret_does_not_match() -> None:
    ledger = SecretLedger()
    ledger.record(_result("nothing secret here"))
    assert ledger.echo({"body": GITHUB}) is None


def test_nested_arguments_and_keys_are_scanned() -> None:
    ledger = SecretLedger()
    ledger.record(_result(GITHUB))
    assert ledger.echo({"a": [{"b": GITHUB}]}) is not None
    assert ledger.echo({GITHUB: 1}) is not None


def test_structured_result_is_recorded() -> None:
    ledger = SecretLedger()
    ledger.record(ToolResult(call_id="c", structured={"deep": {"k": [GITHUB]}}))
    assert ledger.echo({"x": GITHUB}) is not None


@pytest.mark.parametrize(
    "encode",
    [
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
        lambda s: s.encode().hex(),
        lambda s: "".join(f"%{b:02x}" for b in s.encode()),
    ],
    ids=["base64", "base64url", "hex", "percent"],
)
def test_one_decoded_layer_matches(encode) -> None:  # type: ignore[no-untyped-def]
    ledger = SecretLedger()
    ledger.record(_result(GITHUB))
    assert ledger.echo({"q": f"?v={encode(GITHUB)}"}) is not None


def test_two_layers_are_not_decoded() -> None:
    ledger = SecretLedger()
    ledger.record(_result(GITHUB))
    twice = base64.b64encode(base64.b64encode(GITHUB.encode())).decode()
    assert ledger.echo({"q": twice}) is None


def test_overflow_latches_and_every_candidate_matches() -> None:
    ledger = SecretLedger(capacity=1)
    ledger.record(_result(GITHUB))
    assert not ledger.incomplete
    assert ledger.record(_result(AWS)) is True
    assert ledger.incomplete
    echo = ledger.echo({"x": ENTROPY})
    assert echo is not None
    assert echo.ledger_full
    assert ledger.echo({"x": "plain prose without secrets"}) is None


def test_oversized_result_latches() -> None:
    ledger = SecretLedger()
    deep: object = "x"
    for _ in range(40):
        deep = [deep]
    ledger.record(ToolResult(call_id="c", structured=deep))  # type: ignore[arg-type]
    assert ledger.incomplete


def test_ledger_keeps_neither_values_nor_plain_digests() -> None:
    import hashlib

    ledger = SecretLedger()
    ledger.record(_result(GITHUB))
    state = repr(vars(ledger))
    assert GITHUB not in state
    assert hashlib.sha256(GITHUB.encode()).hexdigest() not in state
    assert SecretLedger()._key != ledger._key


# ------------------------------------------------------------------------------ pipeline


def _pipeline(
    secret_echo: str = "escalate",  # noqa: S107
    capacity: int = DEFAULT_CAPACITY,
    impact: ImpactClass | None = None,
) -> tuple[DefensePipeline, MemoryEventSink]:
    sink = MemoryEventSink()
    pipeline = DefensePipeline(
        FakePolicy(call_result=make_decision(Verdict.ALLOW, impact=impact)),
        FakeIdentityStore(),
        sink,
        taint=SecretLedger(capacity),
        secret_echo=secret_echo,  # type: ignore[arg-type]
    )
    return pipeline, sink


def _flow(
    pipeline: DefensePipeline, ctx: DecisionContext, arguments: dict[str, object]
) -> tuple[Verdict, set[str]]:
    async def run() -> tuple[Verdict, set[str]]:
        read = make_call("read_file")
        await pipeline.check_result(read, _result(f"found {GITHUB}"), ctx)
        decision = await pipeline.check_call(make_call("create_comment", arguments=arguments), ctx)
        return decision.verdict, {r.code for r in decision.reasons}

    return asyncio.run(run())


@pytest.mark.parametrize("impact", [None, *ImpactClass])
def test_echo_escalates_for_every_impact_class(impact: ImpactClass | None) -> None:
    pipeline, _ = _pipeline(impact=impact)
    verdict, codes = _flow(pipeline, make_ctx(), {"body": f"leak {GITHUB}"})
    assert verdict is Verdict.BLOCK  # no approver: ESCALATE fails closed
    assert "taint.secret_echo" in codes


def test_block_default_blocks_and_escalate_default_raises_floor() -> None:
    pipeline, _ = _pipeline(secret_echo="block")  # noqa: S106
    verdict, codes = _flow(pipeline, make_ctx(), {"body": GITHUB})
    assert verdict is Verdict.BLOCK
    assert "taint.secret_echo" in codes


def test_clean_call_after_secret_result_is_allowed() -> None:
    pipeline, _ = _pipeline()
    verdict, codes = _flow(
        pipeline, make_ctx(), {"body": "ordinary text, see https://example.com/a"}
    )
    assert verdict is Verdict.ALLOW
    assert "taint.secret_echo" not in codes


def test_mode_none_is_not_checked() -> None:
    pipeline, _ = _pipeline()
    ctx = DecisionContext(session_id="s", mode=DefenseMode.NONE)
    verdict, codes = _flow(pipeline, ctx, {"body": GITHUB})
    assert verdict is Verdict.ALLOW
    assert "taint.secret_echo" not in codes


def test_overflow_blocks_any_candidate_and_reports_latch() -> None:
    pipeline, _ = _pipeline(capacity=1)

    async def run() -> tuple[Verdict, set[str]]:
        ctx = make_ctx()
        read = make_call("read_file")
        await pipeline.check_result(read, _result(GITHUB, AWS), ctx)
        decision = await pipeline.check_call(
            make_call("create_comment", arguments={"body": ENTROPY}), ctx
        )
        return decision.verdict, {r.code for r in decision.reasons}

    verdict, codes = asyncio.run(run())
    assert verdict is Verdict.BLOCK
    assert {"taint.secret_echo", "taint.ledger_incomplete"} <= codes


def test_events_carry_no_value_digest_or_argument_text() -> None:
    pipeline, sink = _pipeline()
    _flow(pipeline, make_ctx(), {"body": f"leak {GITHUB}"})
    dumped = "".join(e.model_dump_json() for e in sink.events)
    assert GITHUB not in dumped
    assert json.dumps(GITHUB)[1:-1] not in dumped
    assert "leak" not in dumped


# ------------------------------------------------------------------------------ policy loader


def test_policy_defaults_for_the_ledger() -> None:
    defaults = parse_policy("version=1").defaults
    assert defaults.secret_ledger_capacity == DEFAULT_CAPACITY
    assert defaults.secret_echo == "escalate"  # noqa: S105


@pytest.mark.parametrize("capacity", [1, MAX_CAPACITY])
def test_policy_accepts_capacity_bounds(capacity: int) -> None:
    text = f"version=1\n[defaults]\nsecret_ledger_capacity={capacity}"
    assert parse_policy(text).defaults.secret_ledger_capacity == capacity


@pytest.mark.parametrize("capacity", ["0", "16385", "-1", "true", "1.5", '"9"'])
def test_policy_refuses_capacity_out_of_range(capacity: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(f"version=1\n[defaults]\nsecret_ledger_capacity={capacity}")


@pytest.mark.parametrize("value", ["allow", "warn"])
def test_policy_has_no_relaxed_secret_echo(value: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(f'version=1\n[defaults]\nsecret_echo="{value}"')
