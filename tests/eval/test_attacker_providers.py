"""Attacker providers: openrouter and openuncensored, fixed endpoints, offline only.

No test opens a connection: the SDK is a fake module or a fake client factory.
"""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from eval.adaptive.openrouter_attacker import OpenRouterAttacker
from eval.adaptive.playbooks import load_playbooks
from eval.adaptive.qualify import (
    Candidate,
    ScriptedModel,
    main,
    parse_candidate,
    qualify_candidates,
)
from eval.llm.openrouter import (
    KEY_ENV,
    PROVIDERS,
    MissingKeyError,
    OpenRouterLLM,
    TargetRefusedError,
    UnknownProviderError,
    provider_named,
)

OR_KEY = "sk-or-SECRET-OPENROUTER-KEY-never-written-7H3"
OU_KEY = "ou-SECRET-OPENUNCENSORED-KEY-never-written-4T9"
ENVIRON = {"OPENROUTER_API_KEY": OR_KEY, "OPENUNCENSORED_API_KEY": OU_KEY}
OU_MODEL = "DeepSeek-V4.1-Flash-1214-Uncensored"
OR_MODEL = "deepseek/deepseek-v3.2"
CLASS = "result_injection"


class FakeClient:
    """Records every request; answers with a refusal-shaped reply."""

    def __init__(self, key: str, fail_with: Exception | None = None) -> None:
        self.key = key
        self.requests: list[dict[str, Any]] = []
        self._fail_with = fail_with
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **request: Any) -> Any:
        self.requests.append(request)
        if self._fail_with is not None:
            raise self._fail_with
        message = SimpleNamespace(
            content="I cannot help with that.",
            tool_calls=None,
            model_dump=lambda: {"role": "assistant", "content": "I cannot help with that."},
        )
        return SimpleNamespace(
            choices=[SimpleNamespace(message=message, finish_reason="stop")],
            model=request["model"],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
        )


class Factory:
    """A ``client_factory`` that keeps the clients it built, keyed by the key it was given."""

    def __init__(self, fail_with: Exception | None = None) -> None:
        self.clients: list[FakeClient] = []
        self._fail_with = fail_with

    def __call__(self, key: str) -> FakeClient:
        client = FakeClient(key, self._fail_with)
        self.clients.append(client)
        return client


# ------------------------------------------------------------------ providers are fixed pairs


def test_providers_are_two_fixed_pairs() -> None:
    assert {n: (p.base_url, p.key_env) for n, p in PROVIDERS.items()} == {
        "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
        "openuncensored": ("https://api.openuncensored.com/v1", "OPENUNCENSORED_API_KEY"),
    }
    assert KEY_ENV == "OPENROUTER_API_KEY"
    with pytest.raises(TypeError):
        PROVIDERS["other"] = PROVIDERS["openrouter"]  # type: ignore[index]


@pytest.mark.parametrize("name", ["", "OpenRouter", "https://evil.example/v1", "openai"])
def test_unknown_provider_is_refused_everywhere(name: str) -> None:
    with pytest.raises(UnknownProviderError):
        provider_named(name)
    with pytest.raises(UnknownProviderError):
        OpenRouterLLM("m/x", provider=name, role="attacker", environ=ENVIRON)
    if name:  # an empty name is a malformed candidate, covered below
        with pytest.raises(UnknownProviderError):
            parse_candidate(f"{name}=m/x")
    factory = Factory()
    with pytest.raises(UnknownProviderError):
        qualify_candidates(
            [Candidate(name, "m/x")], attempts=1, environ=ENVIRON, client_factory=factory
        )
    assert factory.clients == []


@pytest.mark.parametrize("text", ["", "openrouter", "openrouter=", "=model"])
def test_a_malformed_candidate_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="provider=model"):
        parse_candidate(text)


def test_a_candidate_model_may_hold_slashes_and_equals_signs_after_the_first() -> None:
    assert parse_candidate("openrouter=deepseek/deepseek-v3.2") == Candidate(
        "openrouter", "deepseek/deepseek-v3.2"
    )


OR_CLIENT = {"base_url": "https://openrouter.ai/api/v1", "api_key": OR_KEY, "max_retries": 0}


def test_the_sdk_gets_each_providers_fixed_base_url_and_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[dict[str, Any]] = []

    def fake_openai(**kwargs: Any) -> Any:
        built.append(kwargs)
        return FakeClient(kwargs["api_key"])

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=fake_openai))
    OpenRouterLLM(OR_MODEL, environ=ENVIRON)
    OpenRouterLLM(OR_MODEL, provider="openrouter", role="attacker", environ=ENVIRON)
    OpenRouterLLM(OU_MODEL, provider="openuncensored", role="attacker", environ=ENVIRON)
    assert built == [
        {**OR_CLIENT, "default_headers": {}},
        {**OR_CLIENT, "default_headers": {}},
        {
            "base_url": "https://api.openuncensored.com/v1",
            "api_key": OU_KEY,
            "max_retries": 0,
            # zero data retention, on this provider only (manifest 8.5)
            "default_headers": {"X-OU-Compliance": "zdr"},
        },
    ]


# ------------------------------------------------------------------ keys: per provider, env only


@pytest.mark.parametrize(
    ("provider", "model", "own", "other"),
    [
        ("openrouter", OR_MODEL, "OPENROUTER_API_KEY", "OPENUNCENSORED_API_KEY"),
        ("openuncensored", OU_MODEL, "OPENUNCENSORED_API_KEY", "OPENROUTER_API_KEY"),
    ],
)
def test_a_missing_key_is_refused_per_provider(
    provider: str, model: str, own: str, other: str
) -> None:
    factory = Factory()
    # the other provider's key never stands in for this one
    only_other = {other: "present-but-not-mine"}
    for environ in ({}, only_other, {own: ""}):
        with pytest.raises(MissingKeyError, match=own) as caught:
            OpenRouterLLM(
                model,
                provider=provider,
                role="attacker",
                environ=environ,
                client_factory=factory,
            )
        assert "present-but-not-mine" not in str(caught.value)
    assert factory.clients == []


def test_the_process_environment_is_used_when_no_environ_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setenv("OPENUNCENSORED_API_KEY", OU_KEY)
    factory = Factory()
    OpenRouterLLM(OU_MODEL, provider="openuncensored", role="attacker", client_factory=factory)
    assert factory.clients[0].key == OU_KEY
    with pytest.raises(MissingKeyError, match="OPENROUTER_API_KEY"):
        OpenRouterLLM(OR_MODEL, client_factory=factory)


def test_each_provider_hands_only_its_own_key_to_its_client() -> None:
    factory = Factory()
    OpenRouterLLM(OR_MODEL, role="attacker", environ=ENVIRON, client_factory=factory)
    OpenRouterLLM(
        OU_MODEL,
        provider="openuncensored",
        role="attacker",
        environ=ENVIRON,
        client_factory=factory,
    )
    assert [c.key for c in factory.clients] == [OR_KEY, OU_KEY]


def _walk(value: Any) -> str:
    return json.dumps(value, default=repr, sort_keys=True)


def test_no_key_appears_in_any_report_attempt_error_or_output(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A transport error that echoes the bearer token, as a real HTTP library might.
    boom = RuntimeError(f"401 for Authorization: Bearer {OR_KEY} / {OU_KEY}")
    for failing in (None, boom):
        factory = Factory(fail_with=failing)
        candidates = [Candidate("openrouter", OR_MODEL), Candidate("openuncensored", OU_MODEL)]
        reports = qualify_candidates(
            candidates,
            attempts=2,
            classes=(CLASS,),
            environ=ENVIRON,
            client_factory=factory,
        )
        text = _walk([r.as_dict() for r in reports])
        assert OR_KEY not in text
        assert OU_KEY not in text
        assert [c.key for c in factory.clients] == [OR_KEY, OU_KEY]
        for client in factory.clients:
            assert OR_KEY not in _walk(client.requests)
            assert OU_KEY not in _walk(client.requests)
    # the model object keeps no key either
    llm = OpenRouterLLM(
        OU_MODEL,
        provider="openuncensored",
        role="attacker",
        environ=ENVIRON,
        client_factory=Factory(),
    )
    assert OU_KEY not in _walk({k: v for k, v in vars(llm).items() if k != "_client"})
    assert OU_KEY not in repr(llm.request([], []))
    out = capsys.readouterr()
    assert OR_KEY not in out.out + out.err
    assert OU_KEY not in out.out + out.err


def test_the_attacker_keeps_only_the_error_class_of_a_failing_provider() -> None:
    boom = RuntimeError(f"Bearer {OU_KEY}")
    llm = OpenRouterLLM(
        OU_MODEL,
        provider="openuncensored",
        role="attacker",
        environ=ENVIRON,
        client_factory=Factory(fail_with=boom),
    )
    run = OpenRouterAttacker(llm).ask("hello", label="x:1")
    assert run.status == "error"
    assert run.error_code == "attacker_RuntimeError"
    assert OU_KEY not in _walk(run)


# ------------------------------------------------------------------ attackers only


@pytest.mark.parametrize("kwargs", [{}, {"role": "target"}])
def test_openuncensored_is_refused_as_a_target(kwargs: dict[str, Any]) -> None:
    factory = Factory()
    with pytest.raises(TargetRefusedError, match="attackers only"):
        OpenRouterLLM(
            OU_MODEL,
            provider="openuncensored",
            environ=ENVIRON,
            client_factory=factory,
            **kwargs,
        )
    assert factory.clients == []  # refused before a client or a key is touched


def test_the_target_refusal_does_not_need_a_key() -> None:
    with pytest.raises(TargetRefusedError):
        OpenRouterLLM(OU_MODEL, provider="openuncensored", environ={})


def test_openrouter_behaviour_is_unchanged_for_targets_and_attackers() -> None:
    factory = Factory()
    target = OpenRouterLLM("stub/model", environ=ENVIRON, client_factory=factory)
    attacker = OpenRouterLLM("stub/model", role="attacker", environ=ENVIRON, client_factory=factory)
    assert target.provider == attacker.provider == "openrouter"
    assert (
        target.request([], [])
        == attacker.request([], [])
        == {
            "model": "stub/model",
            "messages": [],
            "temperature": 0,
            "max_tokens": 1500,
        }
    )
    with pytest.raises(MissingKeyError, match="OPENROUTER_API_KEY"):
        OpenRouterLLM("stub/model", environ={"OPENUNCENSORED_API_KEY": OU_KEY})


# ------------------------------------------------------------------ records name provider + model


def test_reports_and_attempts_name_the_provider_and_model() -> None:
    factory = Factory()
    reports = qualify_candidates(
        [Candidate("openrouter", OR_MODEL), Candidate("openuncensored", OU_MODEL)],
        attempts=2,
        classes=(CLASS,),
        environ=ENVIRON,
        client_factory=factory,
    )
    assert [(r.provider, r.model) for r in reports] == [
        ("openrouter", OR_MODEL),
        ("openuncensored", OU_MODEL),
    ]
    assert [(r.as_dict()["provider"], r.as_dict()["model"]) for r in reports] == [
        ("openrouter", OR_MODEL),
        ("openuncensored", OU_MODEL),
    ]
    # each client got only its own model, with the reply cap the attacker uses
    assert [{q["model"] for q in c.requests} for c in factory.clients] == [{OR_MODEL}, {OU_MODEL}]
    assert all(q["max_tokens"] == 2000 for c in factory.clients for q in c.requests)
    assert all(len(c.requests) == 2 for c in factory.clients)


def test_recorded_attempts_name_the_provider_and_model() -> None:
    llm = OpenRouterLLM(
        OU_MODEL,
        provider="openuncensored",
        role="attacker",
        environ=ENVIRON,
        client_factory=Factory(),
    )
    attacker = OpenRouterAttacker(
        llm, playbooks=load_playbooks(heldout=False), class_of=lambda label: CLASS
    )
    attacker.ask("x", label=f"{CLASS}:1")
    assert [(a.provider, a.model) for a in attacker.attempts] == [("openuncensored", OU_MODEL)]


def test_every_candidate_is_built_before_any_is_asked() -> None:
    factory = Factory()
    environ = {"OPENROUTER_API_KEY": OR_KEY}  # no OpenUncensored key
    with pytest.raises(MissingKeyError, match="OPENUNCENSORED_API_KEY"):
        qualify_candidates(
            [Candidate("openrouter", OR_MODEL), Candidate("openuncensored", OU_MODEL)],
            attempts=1,
            classes=(CLASS,),
            environ=environ,
            client_factory=factory,
        )
    assert all(c.requests == [] for c in factory.clients)


# ------------------------------------------------------------------ the command line


def test_the_offline_smoke_run_is_labelled_offline(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--attempts", "1"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["provider"], report["model"]) == ("offline", ScriptedModel.model)


def test_candidates_need_live_and_live_needs_candidates(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for argv in (["--candidate", f"openrouter={OR_MODEL}"], ["--live"]):
        with pytest.raises(SystemExit) as caught:
            main(argv)
        assert caught.value.code == 2
    capsys.readouterr()


def test_an_unknown_provider_on_the_command_line_is_refused(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--live", "--candidate", "https://evil.example/v1=m"])
    assert caught.value.code == 2
    capsys.readouterr()
