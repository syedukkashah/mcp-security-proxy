"""Fixture locations and scripted terminal prompts for onboarding tests."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from mcp_security_proxy.clients.model import ClientId, ConfigLocation, Scope


def fake_location(
    root: Path, name: str = "config.json", *, scope: Scope = Scope.USER, writable: bool = True
) -> ConfigLocation:
    project = root if scope in {Scope.PROJECT, Scope.LOCAL} else None
    return ConfigLocation(
        client=ClientId.CLAUDE_CODE,
        scope=scope,
        path=root / name,
        project_root=project,
        writable=writable,
    )


@dataclass
class FakePrompter:
    """Answers ``confirm`` from ``answers`` in order; records everything shown and asked."""

    answers: list[bool] = field(default_factory=list)
    output: list[str] = field(default_factory=list)
    questions: list[str] = field(default_factory=list)

    @classmethod
    def scripted(cls, answers: Iterable[bool]) -> FakePrompter:
        return cls(answers=list(answers))

    def write(self, text: str) -> None:
        self.output.append(text)

    def confirm(self, question: str) -> bool:
        self.questions.append(question)
        if not self.answers:
            raise AssertionError(f"unexpected question: {question!r}")
        return self.answers.pop(0)

    @property
    def text(self) -> str:
        return "".join(self.output)
