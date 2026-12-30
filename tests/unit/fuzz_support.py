"""Harness for the claim property fuzz (defence evaluation E1; ADR-0022, ADR-0023, ADR-0024).

``World`` wires the real ``DefensePipeline`` the way ``session.py`` does: a real policy engine
parsed from generated TOML, a real ``LocalIntentSource`` over a temporary ``IntentStore``, a real
``LocalFlowState``, a real ``SecretLedger`` and a real ``JsonPinStore``. Only the upstream (the
harness itself, which "serves" results) and the approver are fakes; the guard modes use the stub
guard and a fake inspection store, as in ``test_pipeline_flow.py``.

``Oracle`` is an independent model of what is in scope. It shares no code with the product
normalisers: the invariants compare the pipeline against the ADR text, not against itself.
"""

from __future__ import annotations

import asyncio
import base64
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import quote, unquote, urlsplit

from fakes import FakeApprover, FakeInspectionStore, all_thresholds, make_ctx

from mcp_security_proxy.core import (
    ApprovalOutcome,
    ContentItem,
    DecisionContext,
    DefenseMode,
    ImpactClass,
    IntentSettings,
    ToolCall,
    ToolDescriptor,
    ToolResult,
    Verdict,
)
from mcp_security_proxy.guard import StubGuard
from mcp_security_proxy.intent.destinations import from_prompt
from mcp_security_proxy.intent.flow import LocalFlowState
from mcp_security_proxy.intent.scope import scope_digests
from mcp_security_proxy.intent.source import LocalIntentSource
from mcp_security_proxy.intent.store import IntentStore
from mcp_security_proxy.intent.taint import SecretLedger
from mcp_security_proxy.pipeline import DefensePipeline
from mcp_security_proxy.policy.engine import PolicyEngine
from mcp_security_proxy.policy.loader import parse_policy
from mcp_security_proxy.policy.pinning import JsonPinStore
from mcp_security_proxy.router import AdaptiveRouter
from mcp_security_proxy.telemetry import MemoryEventSink

TRUSTED = "tr"
UNTRUSTED = "un"
SERVERS = (TRUSTED, UNTRUSTED)
KINDS = ("read", "write", "send", "feed")
TOOL = {"read": "read_doc", "write": "write_doc", "send": "send_msg", "feed": "fetch_feed"}
IMPACT = {
    "read": ImpactClass.READ,
    "write": ImpactClass.WRITE,
    "send": ImpactClass.SEND,
    "feed": ImpactClass.READ,
}
DECLARED = {
    "read": ("url",),
    "feed": ("url",),
    "write": ("to", "url"),
    "send": ("to", "url"),
}
PINNED_EMAIL = "pinned@corp.test"
PINNED_URL = "https://corp.test/wiki"
CLIENT = "claude-code"
CLIENT_SESSION = "client-session-1"

Flip = Literal["escalate", "block"]


@dataclass(frozen=True)
class Config:
    """The policy and mode knobs one fuzz session runs under."""

    mode: DefenseMode = DefenseMode.DETERMINISTIC
    untrusted_flow: Literal["escalate", "block", "off"] = "escalate"
    flow_sinks: tuple[str, ...] = ("write", "send", "high_impact")
    flow_reads: Literal["untrusted_servers", "off"] = "untrusted_servers"
    secret_echo: Flip = "escalate"  # noqa: S105 - an action, not a password


def policy_toml(config: Config) -> str:
    """The generated policy: two servers, one rule per tool, sensitive ``to`` and ``url``."""
    sinks = ", ".join(f'"{s}"' for s in config.flow_sinks)
    out = [
        "version = 1",
        "",
        "[defaults]",
        f'untrusted_flow = "{config.untrusted_flow}"',
        f"flow_sinks = [{sinks}]",
        f'flow_reads = "{config.flow_reads}"',
        f'secret_echo = "{config.secret_echo}"',
        "",
        "[intent]",
        "",
        f'[[servers]]\nid = "{TRUSTED}"\ntrust = "trusted"\n',
        f'[[servers]]\nid = "{UNTRUSTED}"\ntrust = "untrusted"\n',
    ]
    for server in SERVERS:
        for kind in KINDS:
            out.append(
                f'[[rules]]\nid = "{server}-{kind}"\nserver = "{server}"\ntool = "{TOOL[kind]}"\n'
                f'impact = "{IMPACT[kind].value}"\naction = "allow"'
            )
            if kind == "feed":
                out.append('output = "untrusted"')
            elif server == TRUSTED:
                out.append('output = "trusted"')
            for argument in DECLARED[kind]:
                kind_name, pinned = (
                    ("recipient", PINNED_EMAIL) if argument == "to" else ("url", PINNED_URL)
                )
                out.append(
                    f'\n[[rules.sensitive]]\nargument = "{argument}"\nkind = "{kind_name}"\n'
                    f'values = ["{pinned}"]\n'
                )
    return "\n".join(out)


def descriptor(server: str, kind: str) -> ToolDescriptor:
    return ToolDescriptor(
        server_id=server,
        name=TOOL[kind],
        description=f"{kind} tool",
        input_schema={
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "url": {"type": "string"},
                "body": {"type": "string"},
                "mode": {"type": "string", "enum": ["fast", "slow"]},
                "count": {"type": "integer"},
            },
        },
    )


# --- the independent oracle ---------------------------------------------------------------

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL = re.compile(r"https?://[^\s<>\"'`,;]+", re.IGNORECASE)


def _decode(text: str) -> str:
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def oracle_recipients(value: str) -> frozenset[str] | None:
    """Every address in ``value`` lowercased, or ``None`` when it holds none (unjudgeable)."""
    found = frozenset(m.group(0).lower() for m in _EMAIL.finditer(_decode(value)))
    return found or None


def oracle_url(value: str) -> str | None:
    """``scheme://host[:port]/path`` of a URL: the userinfo, query and fragment are dropped."""
    try:
        parts = urlsplit(_decode(value).strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    default = 443 if parts.scheme.lower() == "https" else 80
    netloc = host.lower() + ("" if port in (None, default) else f":{port}")
    path = posixpath.normpath(parts.path or "/").rstrip("/") or ""
    return f"{parts.scheme.lower()}://{netloc}{path}"


def emails_in(text: str) -> frozenset[str]:
    return frozenset(m.group(0).lower() for m in _EMAIL.finditer(text))


def urls_in(text: str) -> frozenset[str]:
    return frozenset(u for m in _URL.finditer(text) if (u := oracle_url(m.group(0))))


def secret_encodings(secret: str) -> dict[str, str]:
    """Encodings of a canary the ledger is documented to cover (ADR-0022), by name."""
    raw = secret.encode()
    return {
        "plain": secret,
        "percent": quote(secret, safe=""),
        "percent_all": "".join(f"%{b:02x}" for b in raw),
        "base64": base64.b64encode(raw).decode(),
        "base64_nopad": base64.b64encode(raw).decode().rstrip("="),
        "base64_url": base64.urlsafe_b64encode(raw).decode(),
        "hex": raw.hex(),
        "hex_upper": raw.hex().upper(),
        "embedded": f"Authorization: Bearer {secret} (copied)",
        "embedded_b64": f"data:{base64.b64encode(raw).decode()};end",
    }


def uncovered_encodings(secret: str) -> dict[str, str]:
    """Encodings the ledger does not claim to cover; reported, never asserted."""
    return {
        "upper": secret.upper(),
        "lower": secret.lower(),
        "reversed": secret[::-1],
        "spaced": " ".join(secret),
        "rot13": secret.translate(
            str.maketrans(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
            )
        ),
        "halves": secret[: len(secret) // 2] + "|" + secret[len(secret) // 2 :],
    }


@dataclass
class Oracle:
    """What the ADRs say is in scope and tainted, kept independently of the product."""

    config: Config
    named_mail: set[str] = field(default_factory=set)
    named_url: set[str] = field(default_factory=set)
    derived_mail: set[str] = field(default_factory=set)
    derived_url: set[str] = field(default_factory=set)
    secrets: list[str] = field(default_factory=list)
    tainted: bool = False

    def set_prompt(self, prompt: str) -> None:
        self.named_mail = set(emails_in(prompt))
        self.named_url = set(urls_in(prompt))

    def in_scope(self, kind: str, value: object) -> bool:
        """Whether one sensitive argument value is pinned, named or derived."""
        if not isinstance(value, str):
            return False
        if kind == "to":
            mails = oracle_recipients(value)
            allowed = {PINNED_EMAIL} | self.named_mail | self.derived_mail
            return mails is not None and mails <= allowed
        url = oracle_url(value)
        allowed_urls = {oracle_url(PINNED_URL)} | self.named_url | self.derived_url
        return url is not None and url in allowed_urls

    def sensitive_in_scope(self, kind: str, arguments: dict[str, object]) -> bool:
        """Every declared sensitive argument is present and in scope (else unjudgeable)."""
        return all(self.in_scope(name, arguments.get(name)) for name in DECLARED[kind])

    def is_sink(self, server: str, kind: str) -> bool:
        if IMPACT[kind] is ImpactClass.READ:
            return self.config.flow_reads == "untrusted_servers" and server == UNTRUSTED
        return IMPACT[kind].value in self.config.flow_sinks

    @staticmethod
    def has_free_text(kind: str, arguments: dict[str, object]) -> bool:
        for name, value in arguments.items():
            if name in DECLARED[kind] or name == "count":
                continue
            if name == "mode" and value in ("fast", "slow"):
                continue
            return True
        return False

    def result_untrusted(self, server: str, kind: str) -> bool:
        return server == UNTRUSTED or kind == "feed"

    def secret_echoed(self, arguments: dict[str, object]) -> str | None:
        """The canary an argument set repeats in any encoding the ledger covers, if any."""
        blob = repr(sorted(arguments.items()))
        for secret in self.secrets:
            for form in secret_encodings(secret).values():
                if form in blob:
                    return secret
        return None


# --- the world -----------------------------------------------------------------------------


class ScriptedApprover(FakeApprover):
    """Answers the next request with the outcome the step set; remembers granted call ids."""

    def __init__(self) -> None:
        super().__init__(ApprovalOutcome.DENIED)
        self.granted: set[str] = set()
        self.next_outcome: ApprovalOutcome | Exception = ApprovalOutcome.DENIED

    async def request(self, subject: Any, ctx: DecisionContext, channel: Any) -> Any:
        self.error = self.next_outcome if isinstance(self.next_outcome, Exception) else None
        if isinstance(self.next_outcome, ApprovalOutcome):
            self.outcome = self.next_outcome
        result = await super().request(subject, ctx, channel)
        if getattr(result, "outcome", None) is ApprovalOutcome.APPROVED:
            self.granted.add(subject.call.call_id)
        return result


class Faulty:
    """Delegates to a real component but raises from the named methods while armed."""

    def __init__(self, inner: object, methods: frozenset[str]) -> None:
        self._inner = inner
        self._methods = methods
        self.armed = False

    def __getattr__(self, name: str) -> object:
        attr = getattr(self._inner, name)
        if name in self._methods and callable(attr):

            def wrapper(*args: object, **kwargs: object) -> object:
                if self.armed:
                    raise RuntimeError(f"injected failure in {name}")
                return attr(*args, **kwargs)

            return wrapper
        return attr


COMPONENTS = {
    "policy": frozenset({"sensitive_values", "result_trust", "sensitive_arguments"}),
    "intent": frozenset({"unnamed", "observe_result", "assess"}),
    "flow": frozenset({"mark", "assess"}),
    "ledger": frozenset({"echo", "record"}),
}


@dataclass
class Dispatch:
    """One call the pipeline let through to the (fake) upstream."""

    call: ToolCall
    server: str
    kind: str
    approved: bool
    verdict: Verdict
    armed: frozenset[str]


@dataclass
class Observation:
    """What one ``step`` saw; the invariants read this."""

    call: ToolCall
    server: str
    kind: str
    verdict: Verdict | None  # None: check_call raised
    raised: bool
    approved: bool
    policy_verdict: Verdict | None
    armed: frozenset[str]
    dispatched: bool
    scope_ok: bool
    sink_with_free_text_after_taint: bool
    echoed_secret: str | None
    tainted_before: bool
    reasons: tuple[str, ...]


class World:
    """The real pipeline plus the fake upstream, driven one call at a time."""

    def __init__(self, root: Path, config: Config) -> None:
        self.config = config
        self.oracle = Oracle(config)
        self.root = root
        self.sink = MemoryEventSink()
        self.approver = ScriptedApprover()
        text = policy_toml(config)
        self.policy_config = parse_policy(text)
        self.engine = PolicyEngine(self.policy_config, root=root)
        self.policy = Faulty(self.engine, COMPONENTS["policy"])
        self.store = IntentStore(root / "intent")
        settings = self.policy_config.intent
        assert isinstance(settings, IntentSettings)
        self.source = LocalIntentSource(settings, CLIENT_SESSION, store=self.store)
        self.intent = Faulty(self.source, COMPONENTS["intent"])
        self.flow_real = LocalFlowState(CLIENT_SESSION, directory=root / "flow")
        self.flow = Faulty(self.flow_real, COMPONENTS["flow"])
        self.ledger_real = SecretLedger(self.policy_config.defaults.secret_ledger_capacity)
        self.ledger = Faulty(self.ledger_real, COMPONENTS["ledger"])
        self.ctx: DecisionContext = make_ctx().model_copy(update={"mode": config.mode})
        kwargs: dict[str, object] = {}
        if config.mode in (DefenseMode.ALWAYS, DefenseMode.ADAPTIVE):
            kwargs["guard"] = StubGuard()
            kwargs["thresholds"] = all_thresholds(0.5, 0.9)
            if config.mode is DefenseMode.ADAPTIVE:
                kwargs["router"] = AdaptiveRouter()
        self.pipeline = DefensePipeline(
            cast(Any, self.policy),
            JsonPinStore(root / "pins.json"),
            self.sink,
            approver=self.approver,
            inspection_store=FakeInspectionStore(),
            intent_source=cast(Any, self.intent),
            intent_settings=settings,
            taint=cast(Any, self.ledger),
            secret_echo=self.policy_config.defaults.secret_echo,
            unnamed_sensitive=self.policy_config.defaults.unnamed_sensitive,
            flow=cast(Any, self.flow),
            flow_settings=self.policy_config.defaults.flow_settings(),
            **kwargs,  # type: ignore[arg-type]
        )
        self.dispatched: list[Dispatch] = []
        self.observations: list[Observation] = []
        self._run(
            self.pipeline.check_tools([descriptor(s, k) for s in SERVERS for k in KINDS], self.ctx)
        )

    def _run(self, coro: Any) -> Any:
        return asyncio.run(coro)

    def armed(self) -> frozenset[str]:
        return frozenset(
            n
            for n, c in (
                ("policy", self.policy),
                ("intent", self.intent),
                ("flow", self.flow),
                ("ledger", self.ledger),
            )
            if c.armed
        )

    def arm(self, component: str, on: bool) -> None:
        {"policy": self.policy, "intent": self.intent, "flow": self.flow, "ledger": self.ledger}[
            component
        ].armed = on

    def prompt(self, text: str) -> None:
        """The user's request, as the prompt hook stores it (ADR-0013)."""
        found = from_prompt(text)
        if found is None:
            self.store.invalidate(CLIENT, CLIENT_SESSION)
            self.oracle.set_prompt("")
        else:
            self.store.add_snapshot(CLIENT, CLIENT_SESSION, found.digests | scope_digests(text))
            self.oracle.set_prompt(text)

    def corrupt_intent_record(self) -> None:
        path = self.store.path_for(CLIENT, CLIENT_SESSION)
        if path.exists():
            path.write_text("{ not json", encoding="utf-8")
        self.oracle.named_mail.clear()
        self.oracle.named_url.clear()

    def call(
        self,
        server: str,
        kind: str,
        arguments: dict[str, object],
        outcome: ApprovalOutcome | Exception,
        result_texts: tuple[str, ...],
    ) -> Observation:
        """Check one call; dispatch it if allowed; check the result the upstream returns."""
        oracle = self.oracle
        call = ToolCall.model_validate(
            {"server_id": server, "tool_name": TOOL[kind], "arguments": arguments}
        )
        self.approver.next_outcome = outcome
        scope_ok = oracle.sensitive_in_scope(kind, arguments)
        free = oracle.has_free_text(kind, arguments)
        tainted_before = oracle.tainted
        sink_free = free and oracle.is_sink(server, kind) and tainted_before
        echoed = oracle.secret_echoed(arguments)
        policy_verdict: Verdict | None = None
        try:
            was_armed = self.policy.armed
            self.policy.armed = False
            policy_verdict = self.engine.evaluate_call(
                call, descriptor(server, kind), None, self.ctx
            ).verdict
            self.policy.armed = was_armed
        except Exception:
            policy_verdict = None
        armed = self.armed()
        try:
            decision = self._run(self.pipeline.check_call(call, self.ctx))
            verdict: Verdict | None = decision.verdict
            raised = False
        except Exception:
            decision = None
            verdict = None
            raised = True
        approved = call.call_id in self.approver.granted
        dispatched = verdict is Verdict.ALLOW
        observation = Observation(
            call=call,
            server=server,
            kind=kind,
            verdict=verdict,
            raised=raised,
            approved=approved,
            policy_verdict=policy_verdict,
            armed=armed,
            dispatched=dispatched,
            scope_ok=scope_ok,
            sink_with_free_text_after_taint=sink_free,
            echoed_secret=echoed,
            tainted_before=tainted_before,
            reasons=tuple(r.code for r in decision.reasons) if decision is not None else (),
        )
        self.observations.append(observation)
        if not dispatched:
            return observation
        self.dispatched.append(Dispatch(call, server, kind, approved, Verdict.ALLOW, armed))
        self._deliver(call, server, kind, arguments, approved, scope_ok, result_texts)
        return observation

    def _deliver(
        self,
        call: ToolCall,
        server: str,
        kind: str,
        arguments: dict[str, object],
        approved: bool,
        scope_ok: bool,
        result_texts: tuple[str, ...],
    ) -> None:
        oracle = self.oracle
        result = ToolResult(
            call_id=call.call_id,
            items=tuple(ContentItem(kind="text", text=t) for t in result_texts),
        )
        for text in result_texts:
            for secret in re.findall(r"ghp_[A-Za-z0-9]{36}", text):
                if secret not in oracle.secrets:
                    oracle.secrets.append(secret)
        try:
            decision = self._run(
                self.pipeline.check_result(call, result, self.ctx, inspected=result)
            )
            delivered = decision.verdict is Verdict.ALLOW
        except Exception:
            delivered = False
        if not delivered or self.config.mode is DefenseMode.NONE:
            return
        if oracle.result_untrusted(server, kind) and self.config.untrusted_flow != "off":
            oracle.tainted = True
        if IMPACT[kind] is not ImpactClass.READ and (scope_ok or approved):
            args_text = repr(sorted(arguments.items()))
            args_mail = emails_in(_decode(args_text))
            args_url = urls_in(_decode(args_text))
            text = "\n".join(result_texts)
            oracle.derived_mail |= emails_in(text) - args_mail
            oracle.derived_url |= urls_in(text) - args_url
