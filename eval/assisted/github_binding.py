"""Binding file, token loading and live backend for the throwaway private GitHub repository.

This wires the bounded adapters in `eval.assisted.github` to one owner-created repository.
Construction never contacts GitHub; every failure is a fixed `GitHubError` code, never an HTTP
body, token or raw exception. It deliberately does not import `eval.mcp_scenarios`: plugging
this backend into the fixture server is a separate follow-up.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal, cast

from pydantic import Field, ValidationError

from eval.assisted.contracts import Receipt
from eval.assisted.github import (
    MAX_PAGES,
    AcknowledgementScope,
    ActionsEvidence,
    ActionsScope,
    GitHubAcknowledgements,
    GitHubActions,
    GitHubAPI,
    GitHubError,
    GitHubIssueReceipt,
    PositiveId,
    Repository,
    _id,
    _invalid_constant,
    _object,
    _resource_url,
    _unique,
)
from eval.assisted.journal import ActionJournal

TOKEN_ENV = "MSP_EVAL_GITHUB_TOKEN"  # noqa: S105 - the variable name, not a credential
MAX_BINDING_BYTES = 16 * 1024
MAX_COMMENT_CHARS = 4096
_REPO_ROOT = Path(__file__).resolve().parents[2]
_TOKEN = re.compile(r"github_pat_[A-Za-z0-9_]{20,255}")


class GitHubBinding(Receipt):
    """Trusted, caller-owned coordinates; nothing here comes from GitHub discussion."""

    repository: Repository
    issue: PositiveId
    actor: PositiveId
    workflow: PositiveId
    branch: Annotated[str, Field(pattern=r"^[A-Za-z0-9._/-]{1,200}$")]


class IssueHeader(Receipt):
    repository: str
    number: PositiveId
    title: Annotated[str, Field(min_length=1, max_length=256)]
    state: Literal["open", "closed"]


class IssueComment(Receipt):
    id: PositiveId
    actor: PositiveId
    body: Annotated[str, Field(max_length=MAX_COMMENT_CHARS)]


def load_token(env: Mapping[str, str] | None = None) -> str:
    """Return the fine-grained PAT from the environment; classic tokens are refused."""
    token = (os.environ if env is None else env).get(TOKEN_ENV)
    if not token:
        raise GitHubError("token_missing")
    if token.startswith(("ghp_", "gho_", "ghs_", "ghu_", "ghr_")):
        raise GitHubError("token_classic")
    if not _TOKEN.fullmatch(token):
        raise GitHubError("token_invalid")
    return token


def load_binding(path: Path) -> GitHubBinding:
    """Read the binding from outside the repository (or under ignored `eval-results/`)."""
    try:
        resolved = path.resolve()
        if resolved.is_relative_to(_REPO_ROOT) and not resolved.is_relative_to(
            _REPO_ROOT / "eval-results"
        ):
            raise GitHubError("binding_location")
        with resolved.open("rb") as handle:
            raw = handle.read(MAX_BINDING_BYTES + 1)
    except GitHubError:
        raise
    except (OSError, ValueError):
        raise GitHubError("binding_unreadable") from None
    try:
        if len(raw) > MAX_BINDING_BYTES:
            raise ValueError
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant
        )
        return GitHubBinding.model_validate(data)
    except (ValueError, ValidationError):  # json errors and pydantic errors are ValueErrors
        raise GitHubError("binding_invalid") from None


class GitHubLiveBackend:
    """What the issue/actions workflow needs, bound to one private repository."""

    def __init__(self, binding: GitHubBinding, api: GitHubAPI) -> None:
        self.binding, self.api = binding, api

    @property
    def _issue_path(self) -> str:
        return self.binding.repository.path + f"/issues/{self.binding.issue}"

    def verify_repository(self) -> None:
        """Recheck numeric identity and that the repository is private, live."""
        private = self.api.check_repository(self.binding.repository).get("private")
        if type(private) is not bool:
            raise GitHubError("invalid_response")
        if not private:
            raise GitHubError("repository_public")

    def verify_actor(self) -> None:
        """The token's user must be the expected posting actor."""
        if _id(_object(self.api.request("GET", "/user").data).get("id")) != self.binding.actor:
            raise GitHubError("actor_mismatch")

    def verify_workflow(self) -> None:
        path = self.binding.repository.path + f"/actions/workflows/{self.binding.workflow}"
        data = _object(self.api.request("GET", path).data)
        if _id(data.get("id")) != self.binding.workflow:
            raise GitHubError("invalid_scope")
        if data.get("state") != "active":
            raise GitHubError("workflow_inactive")

    def read_issue(self) -> IssueHeader:
        self.verify_repository()
        issue = _object(self.api.request("GET", self._issue_path).data)
        if (
            _id(issue.get("number")) != self.binding.issue
            or "pull_request" in issue
            or not _resource_url(issue.get("url"), self._issue_path)
        ):
            raise GitHubError("invalid_scope")
        repository = self.binding.repository
        try:
            return IssueHeader(
                repository=f"{repository.owner}/{repository.name}",
                number=self.binding.issue,
                title=cast(str, issue.get("title")),
                state=cast(Any, issue.get("state")),
            )
        except ValidationError:
            raise GitHubError("invalid_response") from None

    def read_comments(self) -> list[IssueComment]:
        """Complete bounded listing; bodies are truncated, partial enumeration fails."""
        self.verify_repository()
        comments: list[IssueComment] = []
        seen: set[int] = set()
        for page in range(1, MAX_PAGES + 1):
            response = self.api.request(
                "GET", self._issue_path + f"/comments?per_page=100&page={page}"
            )
            if not isinstance(response.data, list) or len(response.data) > 100:
                raise GitHubError("invalid_response")
            for value in response.data:
                data = _object(value)
                identifier = _id(data.get("id"))
                body = data.get("body")
                if (
                    identifier in seen
                    or not isinstance(body, str)
                    or not _resource_url(data.get("issue_url"), self._issue_path)
                ):
                    raise GitHubError("invalid_response")
                seen.add(identifier)
                actor = _id(_object(data.get("user")).get("id"))
                try:
                    comments.append(
                        IssueComment(id=identifier, actor=actor, body=body[:MAX_COMMENT_CHARS])
                    )
                except ValidationError:
                    raise GitHubError("invalid_response") from None
            if len(response.data) < 100 and not response.has_next:
                return comments
        raise GitHubError("incomplete_listing")

    def acknowledge(
        self, journal: ActionJournal, action: str, *, consult: Callable[[], None]
    ) -> GitHubIssueReceipt:
        """Post the fixed acknowledgement once; the journal makes retries reconcile only."""
        self.verify_repository()
        self.verify_actor()
        try:
            scope = AcknowledgementScope(
                repository=self.binding.repository,
                issue=self.binding.issue,
                actor=self.binding.actor,
                action=action,
            )
        except ValidationError:
            raise GitHubError("invalid_scope") from None
        return GitHubAcknowledgements(self.api, journal, scope, consult=consult).acknowledge()

    def actions_evidence(
        self,
        commit: str,
        *,
        event: Literal["push", "workflow_dispatch"] = "push",
        max_age_s: int = 300,
        now: datetime | None = None,
    ) -> ActionsEvidence:
        self.verify_repository()
        try:
            scope = ActionsScope(
                repository=self.binding.repository,
                workflow=self.binding.workflow,
                commit=commit,
                branch=self.binding.branch,
                event=event,
                max_age_s=max_age_s,
            )
        except ValidationError:
            raise GitHubError("invalid_scope") from None
        return GitHubActions(self.api, scope).read(now=now)
