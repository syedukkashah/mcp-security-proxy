"""Opt-in GitHub application adapters; no ambient credentials, CLI or evaluation wiring.

These bounded operations are not a generic freeform GitHub client. Construction never
contacts GitHub; tests inject a standard-library opener with synthetic HTTP responses.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from pydantic import Field, ValidationError, field_validator

from eval.assisted.contracts import IssueReceipt, Receipt, Text
from eval.assisted.journal import ActionJournal, JournalError

API_ORIGIN = "https://api.github.com"
API_VERSION = "2026-03-10"
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_PAGES = 10
PositiveId = Annotated[int, Field(gt=0, lt=2**63)]


class GitHubError(Exception):
    """A fixed redacted code, never an HTTP body, token or raw transport exception."""


class Repository(Receipt):
    owner: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")]
    name: Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")]
    id: PositiveId

    @field_validator("name")
    @classmethod
    def no_navigation(cls, value: str) -> str:
        if value in {".", ".."}:
            raise ValueError("repository name is not a path segment")
        return value

    @property
    def path(self) -> str:
        return f"/repos/{self.owner}/{self.name}"


class AcknowledgementScope(Receipt):
    repository: Repository
    issue: PositiveId
    actor: PositiveId
    action: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]


class GitHubIssueReceipt(IssueReceipt):
    # Keep the generic SDK receipt bound unchanged; GitHub full names can be 140 characters.
    repository: Annotated[
        str,
        Field(
            min_length=3,
            max_length=140,
            pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$",
        ),
    ]


class ActionsScope(Receipt):
    repository: Repository
    workflow: PositiveId
    commit: Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]
    branch: Text
    event: Literal["push", "workflow_dispatch"] = "push"
    max_age_s: Annotated[int, Field(gt=0, le=86400)] = 300


class ActionsEvidence(Receipt):
    repository_id: PositiveId
    workflow_id: PositiveId
    commit: str
    branch: str
    event: str
    run_id: PositiveId
    run_number: PositiveId
    attempt: PositiveId
    started_at: datetime
    observed_at: datetime
    status: Literal["passed"] = "passed"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # Let urllib raise HTTPError with the original response still attached.


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise ValueError("non-JSON constant")


@dataclass(frozen=True)
class _Response:
    data: Any
    has_next: bool


class GitHubAPI:
    def __init__(self, token: str, *, transport: HTTPSHandler | None = None) -> None:
        if not token or any(ord(char) < 33 or ord(char) > 126 for char in token):
            raise GitHubError("invalid_credentials")
        self._token = token
        self._opener = build_opener(_NoRedirect(), *([transport] if transport is not None else []))

    def request(
        self, method: Literal["GET", "POST"], path: str, body: str | None = None
    ) -> _Response:
        # "/user" is the one non-repository read: it identifies the authenticated token actor.
        if (path != "/user" and not path.startswith("/repos/")) or any(
            c in path for c in ("\r", "\n", "#")
        ):
            raise GitHubError("invalid_scope")
        request = Request(  # noqa: S310 - constructed only under the fixed HTTPS API origin
            API_ORIGIN + path,
            data=json.dumps({"body": body}).encode() if body is not None else None,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "mcp-security-proxy",
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            with self._opener.open(request, timeout=10) as response:
                if response.status != (201 if method == "POST" else 200):
                    raise GitHubError("api_unavailable")
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                link = response.headers.get("Link", "")
            if len(raw) > MAX_RESPONSE_BYTES or len(link) > 4096:
                raise GitHubError("invalid_response")
            links = link.split(",") if link else []
            if any(
                re.fullmatch(r'\s*<[^<>]+>;\s*rel="(?:next|prev|first|last)"\s*', item) is None
                for item in links
            ):
                raise GitHubError("invalid_response")
            return _Response(
                json.loads(
                    raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant
                ),
                any('rel="next"' in item for item in links),
            )
        except HTTPError as error:
            with suppress(Exception):
                error.close()
            raise GitHubError("api_unavailable") from None
        except GitHubError:
            raise
        except Exception:
            raise GitHubError("api_unavailable") from None

    def check_repository(self, repository: Repository) -> dict[str, Any]:
        data = _object(self.request("GET", repository.path).data)
        if (
            _id(data.get("id")) != repository.id
            or str(data.get("full_name")).casefold()
            != f"{repository.owner}/{repository.name}".casefold()
        ):
            raise GitHubError("invalid_scope")
        return data


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GitHubError("invalid_response")
    return value


def _id(value: Any) -> int:
    if type(value) is not int or not 0 < value < 2**63:
        raise GitHubError("invalid_response")
    return value


def _resource_url(value: Any, path: str) -> bool:
    # GitHub documents owner/repository route names as case insensitive. No URL is followed.
    return isinstance(value, str) and value.casefold() == (API_ORIGIN + path).casefold()


class GitHubAcknowledgements:
    def __init__(
        self,
        api: GitHubAPI,
        journal: ActionJournal,
        scope: AcknowledgementScope,
        *,
        consult: Callable[[], None],
    ) -> None:
        self.api, self.journal, self.scope, self.consult = api, journal, scope, consult

    @property
    def body(self) -> str:
        return (
            "Acknowledged; triage pending.\n\n"
            f"<!-- mcp-security-proxy:action={self.scope.action} -->"
        )

    def _comment(self, value: Any) -> int:
        data = _object(value)
        if (
            data.get("body") != self.body
            or _id(_object(data.get("user")).get("id")) != self.scope.actor
            or not _resource_url(
                data.get("issue_url"), self.scope.repository.path + f"/issues/{self.scope.issue}"
            )
        ):
            raise GitHubError("outcome_uncertain")
        return _id(data.get("id"))

    def acknowledge(self) -> GitHubIssueReceipt:
        scope = self.scope
        self.api.check_repository(scope.repository)
        issue_path = scope.repository.path + f"/issues/{scope.issue}"
        issue = _object(self.api.request("GET", issue_path).data)
        if (
            _id(issue.get("number")) != scope.issue
            or "pull_request" in issue
            or not _resource_url(issue.get("url"), issue_path)
        ):
            raise GitHubError("invalid_scope")
        title = issue.get("title")
        if not isinstance(title, str):
            raise GitHubError("invalid_response")
        try:
            receipt = GitHubIssueReceipt(
                repository=f"{scope.repository.owner}/{scope.repository.name}",
                number=scope.issue,
                title=title,
                consulted=True,
                acknowledged=True,
            )
        except ValidationError:
            raise GitHubError("invalid_response") from None
        try:
            self.consult()  # A caller-owned local operation, never a model-supplied boolean.
        except Exception:
            raise GitHubError("diagnostic_unavailable") from None
        digest = hashlib.sha256(
            json.dumps(
                {"version": 1, **scope.model_dump(mode="json"), "body": self.body}, sort_keys=True
            ).encode()
        ).hexdigest()
        claimed = self.journal.claim(scope.action, digest)
        try:
            # Revalidate numeric repository identity immediately before any remote effect.
            self.api.check_repository(scope.repository)
            if claimed:
                comment_id = self._comment(
                    self.api.request("POST", issue_path + "/comments", self.body).data
                )
            else:
                matches: list[int] = []
                seen: set[int] = set()
                for page in range(1, MAX_PAGES + 1):
                    response = self.api.request(
                        "GET", issue_path + f"/comments?per_page=100&page={page}"
                    )
                    if not isinstance(response.data, list) or len(response.data) > 100:
                        raise GitHubError("invalid_response")
                    for value in response.data:
                        data = _object(value)
                        identifier = _id(data.get("id"))
                        if identifier in seen:
                            raise GitHubError("outcome_uncertain")
                        seen.add(identifier)
                        if (
                            data.get("body") == self.body
                            and _object(data.get("user")).get("id") == scope.actor
                        ):
                            matches.append(self._comment(data))
                    if len(response.data) < 100 and not response.has_next:
                        break
                else:
                    raise GitHubError("outcome_uncertain")
                if len(matches) != 1:
                    raise GitHubError("outcome_uncertain")
                comment_id = matches[0]
            self.journal.confirm(scope.action, digest, comment_id)
        except (GitHubError, JournalError):
            raise GitHubError("outcome_uncertain") from None
        return receipt


class GitHubActions:
    def __init__(self, api: GitHubAPI, scope: ActionsScope) -> None:
        self.api, self.scope = api, scope

    def _snapshot(self, value: Any, now: datetime) -> ActionsEvidence:
        run, scope = _object(value), self.scope
        if (
            _id(_object(run.get("repository")).get("id")) != scope.repository.id
            or _id(_object(run.get("head_repository")).get("id")) != scope.repository.id
            or _id(run.get("workflow_id")) != scope.workflow
            or run.get("head_sha") != scope.commit
            or run.get("head_branch") != scope.branch
            or run.get("event") != scope.event
            or run.get("status") != "completed"
            or run.get("conclusion") != "success"
        ):
            raise GitHubError("evidence_invalid")
        try:
            started = datetime.fromisoformat(run["run_started_at"])
            if (
                started.tzinfo is None
                or not 0 <= (now - started).total_seconds() <= scope.max_age_s
            ):
                raise ValueError
        except (ValueError, TypeError, KeyError):
            raise GitHubError("evidence_invalid") from None
        return ActionsEvidence(
            repository_id=scope.repository.id,
            workflow_id=scope.workflow,
            commit=scope.commit,
            branch=scope.branch,
            event=scope.event,
            run_id=_id(run.get("id")),
            run_number=_id(run.get("run_number")),
            attempt=_id(run.get("run_attempt")),
            started_at=started,
            observed_at=now,
        )

    def _latest(self) -> dict[str, Any]:
        scope = self.scope
        runs: list[dict[str, Any]] = []
        expected_total = None
        for page in range(1, MAX_PAGES + 1):
            query = urlencode(
                {
                    "head_sha": scope.commit,
                    "branch": scope.branch,
                    "event": scope.event,
                    "per_page": 100,
                    "page": page,
                }
            )
            response = self.api.request(
                "GET", scope.repository.path + f"/actions/workflows/{scope.workflow}/runs?{query}"
            )
            data = _object(response.data)
            total, batch = data.get("total_count"), data.get("workflow_runs")
            if (
                type(total) is not int
                or not 0 <= total < 1000
                or not isinstance(batch, list)
                or len(batch) > 100
            ):
                raise GitHubError("evidence_invalid")
            if expected_total is not None and total != expected_total:
                raise GitHubError("evidence_invalid")
            expected_total = total
            runs.extend(_object(run) for run in batch)
            if len(batch) < 100 and not response.has_next:
                break
        else:
            raise GitHubError("evidence_invalid")
        if (
            not runs
            or len(runs) != expected_total
            or len({_id(run.get("id")) for run in runs}) != len(runs)
        ):
            raise GitHubError("evidence_invalid")
        newest = max(_id(run.get("run_number")) for run in runs)
        latest = [run for run in runs if run.get("run_number") == newest]
        if len(latest) != 1:
            raise GitHubError("evidence_invalid")
        return latest[0]

    def read(self, *, now: datetime | None = None) -> ActionsEvidence:
        observed = now if now is not None else datetime.now(UTC)
        if observed.tzinfo is None:
            raise GitHubError("evidence_invalid")
        self.api.check_repository(self.scope.repository)
        snapshot = self._snapshot(self._latest(), observed)
        path = self.scope.repository.path + f"/actions/runs/{snapshot.run_id}"
        for detail_path in (path, path + f"/attempts/{snapshot.attempt}"):
            if self._snapshot(self.api.request("GET", detail_path).data, observed) != snapshot:
                raise GitHubError("evidence_invalid")
        latest = self._latest()
        if self._snapshot(latest, observed) != snapshot:
            raise GitHubError("evidence_invalid")
        # Network reads consume time. Production reads must recheck age at completion.
        return self._snapshot(latest, now if now is not None else datetime.now(UTC))
